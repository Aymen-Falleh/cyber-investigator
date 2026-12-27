import re

from cyberinv.detect.signin import __file__ as signin
from cyberinv.detect.web import __file__ as web
from cyberinv.investigate.repairs import FIXES


def test_every_weakness_our_rules_can_name_has_a_repair():
    code = "".join(open(path, encoding="utf-8").read() for path in (web, signin))
    assert set(re.findall(r"CWE-\d+", code)) <= set(FIXES)


def test_every_repair_is_complete():
    for fix in FIXES.values():
        assert fix.before != fix.after and fix.steps and fix.check and fix.quote
        assert fix.url.startswith("https://")
