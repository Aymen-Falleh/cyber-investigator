"""How to close each weakness our own web and sign-in rules can find.

These are written by hand, not by a model: a wrong repair is worse than none. Every one was
applied to the shop in `lab/` or follows the page it cites. The quote is copied from that page.
"""

from dataclasses import dataclass

SHEETS = "https://cheatsheetseries.owasp.org/cheatsheets"
CWE = "https://cwe.mitre.org/data/definitions"


@dataclass(frozen=True, slots=True)
class Fix:
    action: str  # one line for the plan
    why: str
    steps: tuple[str, ...]
    before: str
    after: str
    check: str
    title: str
    url: str
    quote: str


FIXES: dict[str, Fix] = {
    "CWE-89": Fix(
        "Build every database query with parameters, never by joining text.",
        "The site put a visitor's words straight into a database command, so the visitor could "
        "write commands of their own.",
        (
            "Find every place where a query is built with +, f-strings or format.",
            "Pass the values separately, so the database never reads them as commands.",
            "Give the site a database account that can only reach the tables it needs.",
            "Treat everything that database account could read as seen by the intruder.",
        ),
        "db.execute(f\"SELECT * FROM products WHERE name LIKE '%{search}%'\")",
        'db.execute("SELECT * FROM products WHERE name LIKE ?", (f"%{search}%",))',
        "Search for a single quote ('). The page should show no results, not an error.",
        "SQL Injection Prevention Cheat Sheet",
        f"{SHEETS}/SQL_Injection_Prevention_Cheat_Sheet.html",
        "parameterized queries when including dynamic data in SQL requests;",
    ),
    "CWE-22": Fix(
        "Only open files inside the one folder meant for visitors.",
        "The site opened any file name it was given, so ../ led out of its folder.",
        (
            "Work out the full path first, then refuse it if it is outside the folder.",
            "Better still, give files an id and look the name up yourself.",
            "Run the site as a user that cannot read system files or secrets.",
            "Change every password and key stored in files the site could read.",
        ),
        "return (FILES / name).read_text()",
        "path = (FILES / name).resolve()\n"
        "if not path.is_relative_to(FILES.resolve()):\n"
        "    raise HTTPException(404)\n"
        "return path.read_text()",
        "Ask for ../../etc/passwd. The site should answer 404.",
        "Path Traversal",
        "https://owasp.org/www-community/attacks/Path_Traversal",
        "Prefer working without user input when using file system calls",
    ),
    "CWE-78": Fix(
        "Stop passing visitors' text to a system shell.",
        "The site ran a system command with a visitor's words in it, so the visitor could add "
        "commands of their own.",
        (
            "Use a library function instead of a system command where one exists.",
            "If a command is needed, pass a list of arguments and never use shell=True.",
            "Accept only the exact form you expect, such as an IP address.",
            "Rebuild the server or container from a clean image: commands may have left something.",
        ),
        'subprocess.run(f"ping -c 1 {host}", shell=True)',
        "address = str(ipaddress.ip_address(host))  # refuses anything else\n"
        'subprocess.run(["ping", "-c", "1", address])',
        "Send 1.1.1.1; id as the address. The site should refuse it.",
        "OS Command Injection Defense Cheat Sheet",
        f"{SHEETS}/OS_Command_Injection_Defense_Cheat_Sheet.html",
        "The primary defense is to avoid calling OS commands directly.",
    ),
    "CWE-307": Fix(
        "Limit failed sign-ins, and ask for a second step such as a code.",
        "Nothing stopped the visitor from trying one password after another.",
        (
            "Change the password of the account that was opened, and end all its sessions.",
            "Block more attempts for a while after about five failures, per account and address.",
            "Turn on a second step at sign-in, first for administrators.",
            "Refuse passwords that appear on lists of leaked ones.",
        ),
        "if password_is_wrong:\n    raise HTTPException(401)",
        "if failures[account] >= 5:\n    raise HTTPException(429)  # until the wait is over\n"
        "if password_is_wrong:\n    failures[account] += 1\n    raise HTTPException(401)",
        "Type a wrong password six times. The sixth answer should be a refusal to try.",
        "Authentication Cheat Sheet",
        f"{SHEETS}/Authentication_Cheat_Sheet.html",
        "The most common protection against these attacks is to implement account lockout, which "
        "prevents any more login attempts for a period after a certain number of failed logins.",
    ),
    "CWE-639": Fix(
        "Check on every request that the record belongs to the person asking.",
        "The site checked that a visitor was signed in, but not whose record they asked for.",
        (
            "Compare the owner of the record with the signed-in account, on the server.",
            "Answer 404 for records of others, so their existence is not revealed.",
            "Do the same for changing and deleting, not only for reading.",
            "Find out whose records were read. You may have to tell those people.",
        ),
        "return orders[number]",
        "order = orders[number]\nif order.owner != current_user:\n    raise HTTPException(404)\n"
        "return order",
        "Sign in as one customer and open an order of another. The answer should be 404.",
        "Insecure Direct Object Reference Prevention Cheat Sheet",
        f"{SHEETS}/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
        "To mitigate IDOR, implement access control checks for each object that users try to "
        "access.",
    ),
    "CWE-538": Fix(
        "Take secret files out of the public folder, and replace the secrets in them.",
        "A file with settings or passwords could be opened from the internet.",
        (
            "Replace every password and key in the file. Assume it was copied.",
            "Move the file out of the folder the web server publishes.",
            "Tell the web server to refuse names that start with a dot.",
        ),
        "location / { root /srv/site; }",
        "location ~ /\\. { deny all; }\nlocation / { root /srv/site/public; }",
        "Open /.env in a browser. The answer should be 403 or 404.",
        "CWE-538: Sensitive Information in an Externally Accessible File",
        f"{CWE}/538.html",
        "Do not expose file and directory information to the user.",
    ),
    "CWE-434": Fix(
        "Keep uploaded files where they can never run as programs.",
        "A file that a visitor uploaded could be opened as a page, and so run as a program.",
        (
            "Copy the unknown file as evidence, then remove it and look for others like it.",
            "Store uploads outside the public folder, under a name the site makes up.",
            "Accept only the file types you need, and check the content too.",
            "Rebuild the server from a clean image: such a file gives full control of the site.",
        ),
        'upload.save(PUBLIC / "uploads" / upload.filename)',
        'if suffix not in {".jpg", ".png", ".pdf"}:\n    raise HTTPException(400)\n'
        'upload.save(PRIVATE / f"{uuid4()}{suffix}")',
        "Upload a text file named test.php. The site should refuse it.",
        "File Upload Cheat Sheet",
        f"{SHEETS}/File_Upload_Cheat_Sheet.html",
        "Store the files on a different server. If that's not possible, store them outside of the "
        "webroot",
    ),
    "CWE-918": Fix(
        "Let the server fetch only addresses from a fixed list.",
        "The site opened any address it was given, including ones only the server can reach.",
        (
            "Keep a list of the sites it may contact, and refuse all others.",
            "Refuse internal addresses after looking up the name, and do not follow redirects.",
            "On a cloud server, replace its access keys: they can be read this way.",
        ),
        "return httpx.get(url).text",
        "if httpx.URL(url).host not in ALLOWED:\n    raise HTTPException(400)\n"
        "return httpx.get(url, follow_redirects=False).text",
        "Ask it to fetch http://127.0.0.1/. The site should refuse.",
        "Server-Side Request Forgery Prevention Cheat Sheet",
        f"{SHEETS}/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
        "Use the output value of the method/library as the IP address to compare against the "
        "allowlist.",
    ),
    "CWE-79": Fix(
        "Show visitors' text as text, never as part of the page's code.",
        "The site repeated a visitor's words as part of the page, so they could run as a script.",
        (
            "Use the automatic escaping of your framework, and find every place that turns it off.",
            "Mark the session cookie HttpOnly, so a script cannot read it.",
            "Add a Content-Security-Policy header as a second barrier.",
        ),
        "<p>{{ comment | safe }}</p>",
        "<p>{{ comment }}</p>",
        "Enter <b>test</b>. The page should show the brackets, not bold text.",
        "Cross Site Scripting Prevention Cheat Sheet",
        f"{SHEETS}/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        "First, when you wish to display data as the user typed it in, start with your "
        "framework\u2019s default output encoding protection.",
    ),
    "CWE-1336": Fix(
        "Never build a page template out of visitors' text.",
        "The site treated a visitor's words as a template, and templates can run code.",
        (
            "Keep templates in files, and pass the words in as a value.",
            "Update the template or logging library if the attack aimed at a known flaw in it.",
            "Rebuild the server from a clean image: this weakness can give full control.",
        ),
        'Template(f"Hello {name}").render()',
        'Template("Hello {{ name }}").render(name=name)',
        "Enter {{7*7}} as a name. The page should show it as typed, not 49.",
        "CWE-1336: Special Elements Used in a Template Engine",
        f"{CWE}/1336.html",
        "Choose a template engine that offers a sandbox or restricted mode, or at least limits "
        "the power of any available expressions, function calls, or commands.",
    ),
}
