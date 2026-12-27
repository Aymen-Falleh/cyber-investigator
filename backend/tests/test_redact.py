import pytest

from cyberinv.intake.events import Event
from cyberinv.intake.redact import Redactor


def test_same_value_same_alias_and_reversible():
    r = Redactor()
    text = "203.0.113.9 then 10.0.0.5 then 203.0.113.9 and 127.0.0.1"
    out = r.text(text)
    assert out == "EXTERNAL_IP-1 then INTERNAL_IP-1 then EXTERNAL_IP-1 and 127.0.0.1"
    assert r.restore(out) == text


def test_learned_names_are_caught_in_free_text():
    r = Redactor()
    r.learn(Event(1, "windows", host="SCRANTON.corp.example", user="CORP\\pbeesly"))
    out = r.text(r"C:\Users\pbeesly\a.exe ran on scranton by pbeesly at SCRANTON.corp.example")
    assert "beesly" not in out.lower() and "scranton" not in out.lower()


def test_secrets_are_removed_and_never_restorable():
    r = Redactor()
    source = (
        "password=hunter2 Authorization: Bearer abc.def GET /?api_key=XYZ&x=1 "
        '{"token": "t0k"} eyJhbGciOiJIUzI1.eyJzdWIi.sig AKIAABCDEFGHIJKLMNOP'
    )
    out = r.text(source)
    for secret in ("hunter2", "abc.def", "XYZ", "t0k", "eyJhbG", "AKIAAB"):
        assert secret not in out and secret not in r.restore(out)
    assert "x=1" in out


def test_shared_names_and_times_are_left_alone():
    r = Redactor()
    r.learn(Event(1, "auth", host="localhost", user="root"))
    assert r.text("root logged in at 10:20:30 from /home/ann") == (
        "root logged in at 10:20:30 from /home/USER-1"
    )


def test_ten_aliases_do_not_collide():
    r = Redactor()
    text = " ".join(f"203.0.113.{i}" for i in range(1, 15))
    assert r.restore(r.text(text)) == text


def test_one_computer_has_one_alias_and_the_domain_is_hidden():
    r = Redactor()
    r.learn(Event(1, "windows", host="PC1.corp.example", user="CORP\\ann"))
    r.learn(Event(2, "windows", host="PC2.corp.example", user="NT AUTHORITY\\SYSTEM"))
    assert r.text("PC1 pc1.corp.example PC2") == "HOST-1 HOST-1 HOST-2"
    assert r.text(r"CORP\ann and NT AUTHORITY\SYSTEM") == r"DOMAIN-1\USER-1 and NT AUTHORITY\SYSTEM"


@pytest.mark.parametrize(
    "command",
    [
        r'"C:\\t\\PsExec64.exe" -accepteula \\\\PC2 -u corp\\ann -p S3cretWord! -i 5 a.exe',
        r'"C:\\Temp\\Rar.exe" a -hpS3cretWord! C:\\a.zip C:\\b',
        "net user joe S3cretWord! /add",
        "curl -u joe:S3cretWord! https://x.example",
        'ConvertTo-SecureString -String "S3cretWord!" -Force -AsPlainText',
        "postgres://app:S3cretWord!@db:5432/shop",
    ],
)
def test_passwords_given_to_programs_are_hidden(command):
    out = Redactor().text(command)
    assert "S3cretWord" not in out and "[SECRET]" in out


@pytest.mark.parametrize(
    "command", ["net user joe /delete", "mkdir -p /srv/app", "docker run -p 80:80 web"]
)
def test_ordinary_options_are_kept(command):
    assert Redactor().text(command) == command


def test_windows_account_numbers_are_hidden():
    text = Redactor().text(r"HKU\S-1-5-21-1830255721-3727074217-2423397540-1107_Classes\Folder")
    assert text == r"HKU\[ACCOUNT]_Classes\Folder" or "1830255721" not in text


def test_names_after_written_out_tabs_are_hidden():
    r = Redactor()
    r.learn(Event(1, "windows", host="nashua.corp.example", user="CORP\\ann"))
    raw = (
        r"Security ID:\t\tS-1-5-21-1830255721-3727074217-2423397540-1107\r\n\tName:\tann\r\n"
        r"Domain:\tcorp\nashua\tfe80::1:2\tAuthorization: Bearer abc123\tpassword=abc123"
    )
    out = r.text(raw).lower()
    for private in ("1830255721", r"\tann", "corp", "nashua", "fe80", "abc123"):
        assert private not in out, private


def test_groups_of_windows_itself_are_not_people():
    r = Redactor()
    r.learn(Event(1, "windows", fields={"TargetUserName": "None", "TargetDomainName": "PC1"}))
    r.learn(Event(2, "windows", fields={"TargetUserName": "Users", "TargetDomainName": "Builtin"}))
    r.learn(Event(3, "windows", user=r"Window Manager\DWM-1"))
    r.learn(Event(4, "windows", user=r"-\ann"))
    kept = r"Protection = None, C:\Users\Public, DWM-1 - ok"
    assert r.text(kept) == kept
    assert r.text("ann") == "USER-1"
    assert r.text(r"(C:\Users\ann), /home/ann;") == r"(C:\Users\USER-1), /home/USER-1;"
