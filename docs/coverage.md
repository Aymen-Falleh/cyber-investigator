# What it can and cannot see

No tool knows every attack. This page says what was tested, so a "no sign" answer can be read for
what it is.

## Logs

| Log | How it was tested |
|---|---|
| Docker and Docker Compose output, with or without times | Real containers |
| Nginx and Apache access logs, also rotated `.gz` files | Unit tests; Nginx also with the [lab](../lab/README.md) |
| FastAPI (Uvicorn) | Unit tests and the lab |
| Linux sign-in log and `journalctl` output | Unit tests; `journalctl` on a real system |
| Windows `.evtx`: Security, System, PowerShell, Sysmon | Nine public recordings of real attack techniques |
| Windows events as JSON | A public recording with 196,081 events |
| Caddy, Vercel | Unit tests written from the official field names. Not tried with a real account |
| Kubernetes | Same format as Docker. Not tried on a cluster |
| Anything else | Kept as plain text. The report says when most lines were not recognised |

Several logs can be sent together. They are merged by time, and each clue names its own file.
Times without a zone are read as UTC, so a log in local time can end up in the wrong order.

## Attacks

| Kind | How it is found |
|---|---|
| Windows intrusions | The SigmaHQ rules for Windows, run without AI |
| Password guessing, also one password on many accounts, and the sign-in that follows | Own rules for web, SSH and Windows |
| Injection into databases, commands and templates; reading files outside the site; web shells; calls to internal addresses; exposed secrets | Own rules based on OWASP guidance |
| New Linux accounts and new administrators | Own rules |

## Known limits

- An access log shows requests and answers. It cannot prove what happened inside the server, so a
  web finding is "possible" at best.
- The body of a POST request is usually not logged, so an attack hidden there is not seen.
- An intruder with administrator rights can change or delete logs. Deleted Windows records are read
  when they are still in the file.
- It never names who did it. It only says which known groups work in a similar way, and often that
  none stands out.
