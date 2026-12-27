# 6. Live web research without trusting it

**Question.** New attacks and tool manuals are not in the graph. How can the app look them up without passing on wrong or hostile pages?

**Decision**
- A small [SearXNG](https://docs.searxng.org) container searches. It needs no key and no fee.
- Each case starts with one search for published incident reports at The DFIR Report and CISA. The model may then use up to three more searches.
- A search result is never proof. The app opens the page and quotes the paragraph that fits best.
- Sources have three levels: official, known security source, unverified site. A claim needs a second source when only one unverified site supports it. Sites where anyone can publish, such as GitHub, are unverified.
- A similar report is always described as "similar methods", never as the same attack.

**Safety**
- Pages are read as text only, up to 2 MB and 12 seconds.
- Private addresses are refused. The app connects to the address it checked, and checks every redirect again.
- Search words never contain names of computers, users, files or domains from the log.
- Page text is marked as untrusted, and cannot end its own quotation.
- Exploit pages are skipped.

**What we saw.** On 27 December 2026 Bing returned unrelated pages, and DuckDuckGo, Brave and Mojeek asked for a captcha or timed out. Yahoo and Mwmbl gave fitting results. Free search can stop working at any time, so the investigation finishes without it and says so.
