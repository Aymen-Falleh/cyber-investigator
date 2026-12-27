import json

from cyberinv.detect.sigma import RuleInfo, SigmaDetector, SigmaHit, own_rules
from cyberinv.intake.events import read_events
from cyberinv.investigate.case import CaseBuilder, sample_of


def web(path: str, status: int, second: int = 0, ip: str = "203.0.113.9", method="GET") -> str:
    clock = f"27/Dec/2026:10:{second // 60:02}:{second % 60:02} +0000"
    return f'{ip} - - [{clock}] "{method} {path} HTTP/1.1" {status} 12 "-" "Mozilla/5.0"'


def ssh(message: str, second: int) -> str:
    return f"2026-12-27T10:00:{second:02}Z shop-server sshd[1]: {message}"


def build(lines, sigma=None):
    return CaseBuilder(sigma).build(read_events(lines))


def test_a_break_in_is_a_strong_clue_with_its_exact_line():
    case = build([web("/", 200), web("/item?id=1%20UNION%20SELECT%20password", 200, 5)])
    [clue] = case.clues
    assert (clue.id, clue.weight, clue.lines) == ("E1", "strong", [2])
    assert case.techniques == ["T1190"] and case.weaknesses == ["CWE-89"]
    assert "UNION" in clue.sample
    assert "203.0.113.9" not in f"{clue.sample} {clue.address} {clue.why}"


def test_background_noise_does_not_become_evidence():
    case = build([web("/.env", 404), web("/index.html", 200, 3)])
    assert [c.weight for c in case.clues] == ["weak"]
    assert case.techniques == [] and case.weaknesses == []


def test_harmless_log_has_no_clues():
    assert build([web("/", 200, n) for n in range(50)]).clues == []


def test_guessed_server_password_is_found_and_names_are_hidden():
    lines = [
        ssh(f"Failed password for maria from 198.51.100.7 port {n} ssh2", n) for n in range(12)
    ]
    lines.append(ssh("Accepted password for maria from 198.51.100.7 port 99 ssh2", 20))
    lines.append(ssh("new user: name=backup2, UID=1002, GID=1002", 30))
    case = build(lines)
    assert [c.weight for c in case.clues] == ["weak", "strong", "strong"]
    assert case.clues[1].lines == [13]
    assert all("maria" not in c.sample and "198.51" not in c.sample for c in case.clues)


def test_one_wrong_password_is_not_an_attack():
    lines = [
        ssh("Failed password for maria from 198.51.100.7 port 1 ssh2", 1),
        ssh("Accepted password for maria from 198.51.100.7 port 1 ssh2", 4),
    ]
    assert build(lines).clues == []


def test_long_silences_are_reported():
    case = build([web("/", 200), web("/", 200).replace(":10:", ":14:")])
    assert len(case.gaps) == 1


def test_windows_rules_and_web_checks_share_one_numbering():
    process = (
        '{"EventID":1,"Channel":"Microsoft-Windows-Sysmon/Operational","Hostname":"PC1.corp.local",'
        '"@timestamp":"2026-12-27T10:00:00Z","Image":"C:\\\\Temp\\\\\\u202ecod.scr",'
        '"CommandLine":"\\u202ecod.scr /S","ProcessGuid":"{1}","ParentProcessGuid":"{0}"}'
    )
    case = build([process, web("/a?x=../../../etc/passwd", 200)], SigmaDetector(own_rules()))
    assert [c.id for c in case.clues] == ["E1", "E2"]
    assert case.clues[0].process and case.families


def test_samples_read_like_sentences_not_raw_records():
    opened = read_events(['{"EventID":10,"SourceImage":"a.exe","TargetImage":"lsass.exe"}'])
    setting = read_events(['{"EventID":13,"TargetObject":"HKLM\\\\X","Details":"DWORD (1)"}'])
    assert sample_of(next(opened)) == "a.exe reached into lsass.exe"
    assert sample_of(next(setting)) == "HKLM\\X = DWORD (1)"


class Alerts:
    """Raises one strong alert per event, each from a different rule."""

    def detect(self, events):
        for n, event in enumerate(events):
            yield SigmaHit(event, RuleInfo(str(n), f"Rule {n}", "high", (), "", (), ""))


def windows(minute):
    time = f"2026-12-27T10:{minute:02}:00Z"
    return json.dumps({"EventID": 1, "Channel": "Security", "Computer": "a", "@timestamp": time})


def test_alerts_count_as_a_break_in_only_when_they_support_each_other():
    assert not build([windows(1), windows(5)], Alerts()).supported
    assert build([windows(1), windows(5), windows(9)], Alerts()).supported
    far = [windows(1), windows(5), windows(9).replace("T10", "T19")]
    assert not build(far, Alerts()).supported


class SameAlert:
    def detect(self, events):
        for event in events:
            yield SigmaHit(event, RuleInfo("1", "Defender switched off", "high", (), "", (), ""))


def test_a_setting_that_defender_wrote_itself_is_blamed_on_nobody():
    def change(writer):
        return json.dumps(
            {"EventID": 13, "Image": writer, "TargetObject": "HKLM\\X", "Details": "1"}
        )

    own = change(r"C:\Program Files\Windows Defender\MsMpEng.exe")
    [clue] = build([own], SameAlert()).clues
    assert clue.nobody and clue.weight == "medium" and "does not show who" in clue.why
    [clue] = build([own, change(r"C:\Windows\System32\reg.exe")], SameAlert()).clues
    assert not clue.nobody and clue.weight == "strong" and clue.count == 2
