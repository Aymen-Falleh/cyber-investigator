from cyberinv.knowledge.advisories import TECHNIQUE, parse_passages, strip_tags

PAGE = """
<h2>Summary</h2><p>This summary must not be included in the passages.</p>
<h2><strong>Technical Details</strong></h2>
<p>See the MITRE ATT&amp;CK Tactics and Techniques section and Indicators of Compromise.</p>
<h3>Initial Access</h3>
<p>Actors sent phishing emails [<a href="/T1566/">T1566</a>] to staff. They then guessed
passwords [<a>T1110.003</a>], [<a>T1078</a>] on servers.</p>
<ul><li>Used PsExec to move between hosts [T1570]
  <ul><li>Copied tools onto each new machine [T1105]</li></ul></li></ul>
<h2><strong>Indicators of Compromise (IOC)</strong></h2><p>Not part of the story [T1486].</p>
"""


def test_reads_narrative_between_real_headings():
    passages = parse_passages(PAGE)
    assert [p.section for p in passages] == [
        "Technical Details",
        "Initial Access",
        "Initial Access",
        "Initial Access",
        "Initial Access",
    ]


def test_labels_stay_with_their_own_sentence():
    labels = [set(p.techniques) for p in parse_passages(PAGE)[1:]]
    assert labels == [{"T1566"}, {"T1110.003", "T1078"}, {"T1570"}, {"T1105"}]


def test_text_never_leaks_the_labels():
    assert not any(TECHNIQUE.search(p.text) for p in parse_passages(PAGE))
    assert strip_tags("Used RDP [T1021.001, T1078] and TA0008 tools.") == "Used RDP and tools."
