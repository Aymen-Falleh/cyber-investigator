import gzip
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cyberinv.detect.web import detect_web
from cyberinv.intake.events import parse_line, read_events

START = datetime(2026, 12, 27, 9, 0, tzinfo=UTC)


def hit(target, status=200, method="GET", ip="203.0.113.9", second=0, agent="Mozilla/5.0"):
    stamp = (START + timedelta(seconds=second)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} 10 "-" "{agent}"'


def rules(*lines):
    return {(f.rule, f.outcome) for f in detect_web(read_events(lines))}


@pytest.mark.parametrize(
    ("target", "rule"),
    [
        ("/item?id=1%27%20OR%20%271%27=%271", "sql-injection"),
        ("/item?id=1%2527%2520UNION%252F%252A%252A%252FSELECT%25201", "sql-injection"),
        ("/item?id=1+AND+SLEEP(5)", "sql-injection"),
        ("/download?file=..%2f..%2f..%2fetc%2fpasswd", "path-traversal"),
        ("/ping?host=1.1.1.1;cat+/app/x", "command-injection"),
        ("/ping?host=$(whoami)", "command-injection"),
        ("/ping?host=1.1.1.1%26whoami", "command-injection"),
        ("/ping?host=1.1.1.1+%26+whoami", "command-injection"),
        ("/hello?name={{7*7}}", "template-injection"),
        ("/fetch?url=http://169.254.169.254/latest/meta-data/", "server-side-request"),
        ("/.env", "secret-files"),
        ("/uploads/a.php?c=1", "web-shell"),
    ],
)
def test_attacks_are_found_and_status_sets_the_outcome(target, rule):
    assert (rule, "possible") in rules(hit(target, 200))
    assert (rule, "attempt") in rules(hit(target, 403))


@pytest.mark.parametrize(
    "target",
    [
        "/search?q=union+jobs+and+select+committees",
        "/search?q=rock+%26+roll+or+jazz",
        "/search?q=O%27Reilly+and+sons",
        "/blog/how-to-drop-a-table-from-a-truck",
        "/products?sort=price&order=desc&page=2",
        "/redirect?next=https://example.com/a",
        "/docs/../docs/intro",
        "/shop?colour=black;size=10",
        "/cats?id=5&cat=siamese",
        "/recipes?q=salt+%26+python+bread",
        "/environment",
    ],
)
def test_ordinary_requests_raise_nothing(target):
    assert rules(hit(target)) == set()


def test_guessing_then_success():
    lines = [hit("/login", 401, "POST", second=i) for i in range(12)]
    assert rules(*lines) == {("password-guessing", "attempt")}
    assert ("password-guessed", "possible") in rules(*lines, hit("/login", 200, "POST", second=13))
    finding = next(detect_web(read_events(lines)))
    assert finding.count == 12 and finding.lines[:3] == [1, 2, 3]


def test_a_forgetful_user_is_not_an_attacker():
    lines = [hit("/login", 401, "POST", second=i * 20) for i in range(4)]
    assert rules(*lines, hit("/login", 200, "POST", second=100)) == set()
    slow = [hit("/login", 401, "POST", second=i * 600) for i in range(20)]
    assert rules(*slow) == set()


def test_scanner_and_path_guessing():
    assert ("scanner", "attempt") in rules(hit("/", agent="sqlmap/1.8"))
    assert ("path-guessing", "attempt") in rules(*[hit(f"/x{i}", 404, second=i) for i in range(30)])


def test_findings_point_to_exact_lines_and_group_by_address():
    lines = [hit("/"), hit("/.env", 404), hit("/.env", 404), hit("/.env", 404, ip="198.51.100.1")]
    found = list(detect_web(read_events(lines)))
    assert [(f.ip, f.lines, f.count) for f in found] == [
        ("203.0.113.9", [2, 3], 2),
        ("198.51.100.1", [4], 1),
    ]


def test_hostile_input_stays_fast():
    import time

    start = time.monotonic()
    nasty = [
        "'" * 20000,
        "../" * 20000,
        "{{" * 20000,
        "' or " * 10000,
        "union " * 10000,
        "/*" * 20000,
    ]
    list(detect_web(e for t in nasty if (e := parse_line(hit("/?q=" + t), 1))))
    assert time.monotonic() - start < 3


def test_wording_shown_to_people_is_plain():
    lines = [
        f'203.0.113.5 - - [27/Dec/2026:10:00:{n:02} +0000] "POST /login HTTP/1.1" {status} 1'
        for n, status in enumerate([401] * 12 + [200])
    ]
    findings = list(detect_web(read_events(lines)))
    assert [f.title for f in findings] == ["Password guessing", "Sign-in after password guessing"]
    assert not any("_" in f"{f.title}{f.reason}" for f in findings)


def behind(service, line):
    return f"{service}  | {line}"


def app(target, status, ip="172.18.0.3"):
    return behind("app-1", f'INFO:     {ip}:4000 - "GET {target} HTTP/1.1" {status}')


def test_an_attack_seen_by_the_proxy_and_the_app_is_counted_once():
    attack = "/item?id=1%27%20UNION%20SELECT%201"
    lines = [
        behind("proxy-1", hit("/", ip="203.0.113.1")), app("/", 200),
        behind("proxy-1", hit(attack, ip="203.0.113.9")), app(attack, 200),
    ]  # fmt: skip
    [finding] = detect_web(read_events(lines))
    assert finding.ip == "203.0.113.9" and finding.count == 1


def test_an_intruder_who_only_visits_one_server_is_not_taken_for_a_proxy():
    lines = [behind("proxy-1", hit("/", ip=f"203.0.113.{n}")) for n in range(1, 4)]
    [finding] = detect_web(read_events([*lines, app("/uploads/a.php", 200)]))
    assert finding.rule == "web-shell"
    [finding] = detect_web(read_events([*lines, app("/uploads/a.php", 200, ip="198.51.100.4")]))
    assert finding.ip == "198.51.100.4"


def test_the_staged_break_in_is_found_without_repeats_or_false_alarms():
    """The log of `lab/`, where the true story is known (lab/answers.md)."""
    with gzip.open(Path(__file__).parent / "data" / "lab.log.gz", "rt") as log:
        found = list(detect_web(read_events(log)))
    assert {f.ip for f in found} == {"172.31.77.66"}
    assert sorted(f.rule for f in found) == [
        "command-injection",
        "password-guessed",
        "password-guessing",
        "path-traversal",
        "record-walk",
        "secret-files",
        "sql-injection",
    ]


def test_counting_through_records_is_weak_alone_and_serious_after_a_break_in():
    walk = [hit(f"/orders/{n}", second=n) for n in range(100, 140)]
    assert rules(*walk) == {("record-walk", "attempt")}
    [finding] = detect_web(read_events(walk))
    assert finding.count == 40
    assert ("record-walk", "possible") in rules(*walk, hit("/i?id=1%20UNION%20SELECT%201"))


def test_normal_browsing_is_not_counting_through_records():
    assert not rules(*[hit(f"/orders/{n * 97}", second=n) for n in range(1, 40)])  # far apart
    assert not rules(*[hit(f"/orders/{n}", ip=f"203.0.113.{n}") for n in range(1, 60)])
    assert not rules(*[hit(f"/news?page={n}", second=n) for n in range(1, 60)])
    assert not rules(*[hit(f"/orders/{n}", status=404, second=n) for n in range(1, 25)])


def test_ordinary_visitors_of_the_lab_raise_nothing():
    with gzip.open(Path(__file__).parent / "data" / "lab.log.gz", "rt") as log:
        calm = [line for line in log if line.startswith("proxy") and "172.31.77.66" not in line]
    assert len(calm) > 500
    assert not list(detect_web(read_events(calm)))
