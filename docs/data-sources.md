# Data sources and licences

| Source | Used for | Licence and notice |
|---|---|---|
| [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) (Nextron Systems) | Logs of healthy Windows computers, only for testing. Not included here | Apache 2.0 |
| [Security-Datasets](https://github.com/OTRF/Security-Datasets) (OTRF) | APT29 day 2 recording, only for testing. Day 1 recording. `frontend/public/cases/` holds a reduced version: event positions, and details of the events in the story, with names replaced | MIT |
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) | Detection. Rule titles, descriptions and links appear in case files | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Each rule's author is kept in the case file and shown with the alert |
| [MITRE ATT&CK](https://attack.mitre.org) | Techniques, groups, tools and defences | [Terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. |
| [Adversary Emulation Library](https://github.com/center-for-threat-informed-defense/adversary_emulation_library) | Answers for the detection score | Apache 2.0 |
| [CISA advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | Reports used as sources in the graph | US government work |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities known to be used in attacks | CC0 1.0 |
| [CWE](https://cwe.mitre.org) and [CAPEC](https://capec.mitre.org) | Weaknesses, attack patterns and published fixes | [CWE terms](https://cwe.mitre.org/about/termsofuse.html), [CAPEC terms](https://capec.mitre.org/about/termsofuse.html). © The MITRE Corporation |
| [MITRE D3FEND](https://d3fend.mitre.org) | Defences for steps ATT&CK has none for | [MIT](https://github.com/d3fend/d3fend-ontology/blob/develop/LICENSE.md), © The MITRE Corporation |
| [COUN7ER by CISA](https://www.cisa.gov/eviction-strategies-tool) | 152 countermeasures with steps and risks, to remove an intruder | [MIT](https://github.com/cisagov/playbook-ng) |
| [OWASP Cheat Sheets](https://cheatsheetseries.owasp.org) and [OWASP Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal) | One quoted sentence and a link for each repair. The steps and code examples are our own | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| [evtx](https://github.com/omerbenamram/pyevtx-rs) | Reads Windows event files. One of its sample files is in our tests | MIT or Apache 2.0 |
| [The lab](../lab/README.md) | The web shop sample case and the log in the tests | Our own, MIT |
| [snowflake-arctic-embed-xs](https://huggingface.co/Snowflake/snowflake-arctic-embed-xs) | Small model that finds sentences by meaning | Apache 2.0 |
| [Kokoro-82M](https://huggingface.co/hexgrad/Kokoro-82M), through [kokoro-onnx](https://github.com/thewh1teagle/kokoro-onnx) | The voice that reads the two solved cases. Only the finished recordings are included (`frontend/public/voice/`) | Apache 2.0 |
| Spectral, Schibsted Grotesk, Spline Sans Mono | Fonts | SIL Open Font License 1.1 |

The APT29 recording is a staged attack in a lab, not a real breach. The app says so on its first screen.
