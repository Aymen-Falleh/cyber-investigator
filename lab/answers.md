# What really happened

| Step | Weakness | In the shop | After the repair |
|---|---|---|---|
| Looking for exposed files | none, all refused | `/.env`, `/.git/config` | same |
| Password guessing, then a sign-in as `maria` | CWE-307, no limit on attempts | `POST /login` | locked after 5 failures |
| Database injection, reads the customer table | CWE-89 | `GET /api/products?search=` | parameters |
| Path traversal, reads `/etc/passwd` | CWE-22 | `GET /files?name=` | stays in its folder |
| Command injection, runs `id` and `ls` | CWE-78 | `GET /tools/ping?host=` | no shell, addresses only |
| Reads the orders of other customers, one by one | CWE-639 | `GET /api/orders/{id}` | owner only |

The last one was chosen **before** any detection rule for it existed, to see what the app does with an
attack it was not prepared for. Result of that first run: the other steps were found, and this one was
**missed**. The rule "Reading records one by one" was written afterwards, so finding it now proves
nothing about unseen attacks.
