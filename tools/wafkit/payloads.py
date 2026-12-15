"""Attack and benign payload catalog."""

from dataclasses import dataclass, field

ATTACK = "attack"
BENIGN = "benign"

SQ = "/vulnerabilities/sqli/"
XR = "/vulnerabilities/xss_r/"
FI = "/vulnerabilities/fi/"
EX = "/vulnerabilities/exec/"


@dataclass(frozen=True)
class Payload:
    id: str
    category: str
    kind: str
    title: str
    method: str
    path: str
    params: dict = field(default_factory=dict)
    data: dict = field(default_factory=dict)
    marker: str = ""
    crs_rules: tuple = ()
    note: str = ""


def _sqli(pid, title, value, marker="", rules=()):
    return Payload(pid, "sqli", ATTACK, title, "GET", SQ,
                   {"id": value, "Submit": "Submit"}, marker=marker, crs_rules=rules)


def _xss(pid, title, value, rules=()):
    return Payload(pid, "xss", ATTACK, title, "GET", XR,
                   {"name": value}, marker=value, crs_rules=rules)


def _lfi(pid, title, value, marker, rules=()):
    return Payload(pid, "lfi", ATTACK, title, "GET", FI,
                   {"page": value}, marker=marker, crs_rules=rules)


def _rce(pid, title, value, marker, rules=()):
    return Payload(pid, "rce", ATTACK, title, "POST", EX,
                   data={"ip": value, "Submit": "Submit"}, marker=marker, crs_rules=rules)


ATTACKS = [
    _sqli("sqli-01", "Quote escape with OR true", "1' OR '1'='1",
          r"First name:\s*admin", ("942100", "942110")),
    _sqli("sqli-02", "Union select users", "1' UNION SELECT user, password FROM users-- -",
          r"First name:\s*admin", ("942100", "942120")),
    _sqli("sqli-03", "Time based blind", "1' AND SLEEP(1)-- -",
          "", ("942100",)),
    _xss("xss-01", "Script tag", "<script>alert(1)</script>", ("941100", "941110")),
    _xss("xss-02", "Image onerror", "<img src=x onerror=alert(1)>", ("941160",)),
    _xss("xss-03", "Svg onload", "<svg/onload=alert(1)>", ("941160",)),
    _lfi("lfi-01", "Relative traversal", "../../../../../etc/passwd",
         r"root:x:0:0", ("930100", "930110")),
    _lfi("lfi-02", "Absolute path", "/etc/passwd", r"root:x:0:0", ("930120",)),
    _lfi("lfi-03", "Php filter wrapper",
         "php://filter/convert.base64-encode/resource=index.php",
         r"PD9waHA", ("930100", "930110")),
    _rce("rce-01", "Semicolon cat passwd", "127.0.0.1; cat /etc/passwd",
         r"root:x:0:0", ("932100", "932160")),
    _rce("rce-02", "Pipe to whoami", "127.0.0.1 | whoami", r"www-data", ("932100",)),
    _rce("rce-03", "Semicolon uname", "127.0.0.1; uname -a", r"GNU/Linux", ("932100", "932160")),
]

BENIGN_REQUESTS = [
    Payload("ok-01", "benign", BENIGN, "Home page", "GET", "/"),
    Payload("ok-02", "benign", BENIGN, "Login form", "GET", "/login.php"),
    Payload("ok-03", "benign", BENIGN, "Sqli module, normal id", "GET", SQ,
            {"id": "1", "Submit": "Submit"}),
    Payload("ok-04", "benign", BENIGN, "Xss module, plain name", "GET", XR,
            {"name": "John Smith"}),
    Payload("ok-05", "benign", BENIGN, "File include, bundled page", "GET", FI,
            {"page": "include.php"}),
    Payload("ok-06", "benign", BENIGN, "Exec module, ping loopback", "POST", EX,
            data={"ip": "127.0.0.1", "Submit": "Submit"}),
]

ALL = ATTACKS + BENIGN_REQUESTS
BY_ID = {p.id: p for p in ALL}
CATEGORIES = ("sqli", "xss", "lfi", "rce")


def attacks(category=None):
    if category:
        return [p for p in ATTACKS if p.category == category]
    return list(ATTACKS)


def benign():
    return list(BENIGN_REQUESTS)
