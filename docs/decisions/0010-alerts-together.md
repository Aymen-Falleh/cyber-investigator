# 10. One alert is not a break-in

**Problem.** Installers, updates and administrators do unusual things. On two healthy Windows computers the rules raised 11 clues, 3 of them strong. An app that shouts "hacked" at every healthy computer is useless, and frightens people.

**Decision.** `investigate/case.py` starts an investigation only when
- three **different** strong Windows alerts happen on one computer within an hour, or
- one of our own rules speaks up that already looks at many lines, such as a sign-in after password guessing.

Otherwise the answer is "This log cannot tell", the alerts are listed, and the reader is asked who caused them.

**Why three.** The busiest healthy hour had two. The recorded attack methods that leave several traces had three to seven, and the full APT29 recording had seventeen.

**The price.** An intruder who triggers one or two alerts is not called a break-in. The alerts are still shown, and the app never says "you are safe".

**Rejected**
- *Asking a model whether an alert is harmless.* It has no more facts than the rule had, and the answer changes from run to run.
- *Switching off rules that fired on healthy computers.* They are right to fire. They only prove little alone.

Results: [evaluation](../evaluation.md#not-crying-wolf).
