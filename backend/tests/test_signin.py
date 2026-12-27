from datetime import UTC, datetime, timedelta

import pytest

from cyberinv.detect.signin import SigninDetector
from cyberinv.intake.events import Event

START = datetime(2026, 1, 1, tzinfo=UTC)


def windows(number, event_id, user, ip="203.0.113.5", **fields):
    fields |= {"EventID": event_id, "TargetUserName": user, "IpAddress": ip}
    time = START + timedelta(seconds=number)
    return Event(number, "windows", time, "PC", user, ip, fields)


def rules(events):
    detector = SigninDetector()
    for event in events:
        detector.add(event)
    return {f.rule: f for f in detector.findings()}


def test_one_password_tried_on_many_windows_accounts():
    failed = [windows(n, 4625, f"user{n}") for n in range(1, 7)]
    found = rules([*failed, windows(9, 4624, "user3", LogonType="3")])
    assert found["signin-guessing"].techniques == ("T1110.003",)
    assert found["signin-guessing"].count == 6
    assert found["signin-guessed"].outcome == "possible" and found["signin-guessed"].lines == [9]


def test_kerberos_failures_count_and_mapped_addresses_are_the_same():
    failed = [windows(n, 4768, f"u{n}", Status="0x6") for n in range(1, 6)]
    good = windows(8, 4768, "ann", ip="::ffff:203.0.113.5", Status="0x0")
    assert set(rules([*failed, good])) == {"signin-guessing", "signin-guessed"}


@pytest.mark.parametrize(
    "events",
    [
        [windows(n, 4625, "ann") for n in range(1, 5)],  # someone forgot a password
        [windows(n, 4625, f"PC{n}$") for n in range(1, 30)],  # computers, not people
        [windows(n, 4625, f"u{n}", ip="-") for n in range(1, 30)],  # nobody to blame
        [windows(n, 4624, f"u{n}", LogonType="3") for n in range(1, 30)],
        [windows(n * 400, 4625, f"u{n}") for n in range(1, 30)],  # one every 7 minutes
    ],
)
def test_normal_sign_ins_are_left_alone(events):
    assert not rules(events)
