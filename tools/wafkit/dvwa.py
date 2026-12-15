"""DVWA client: setup, login, requests."""

import re
import time

import requests

TOKEN_RE = re.compile(r"name=['\"]user_token['\"][^>]*?value=['\"]([^'\"]+)", re.I)
LOGIN_RE = re.compile(r"name=['\"]Login['\"]", re.I)


class DvwaError(RuntimeError):
    pass


class Dvwa:
    def __init__(self, base_url, user="admin", password="password", timeout=20):
        self.base_url = base_url.rstrip("/")
        self.user = user
        self.password = password
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "waf-lab/1.0"

    def url(self, path):
        return self.base_url + (path if path.startswith("/") else "/" + path)

    def get(self, path, **kwargs):
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", True)
        return self.session.get(self.url(path), **kwargs)

    def post(self, path, data=None, **kwargs):
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", True)
        return self.session.post(self.url(path), data=data, **kwargs)

    def request(self, payload):
        if payload.method.upper() == "POST":
            return self.post(payload.path, data=payload.data)
        return self.get(payload.path, params=payload.params)

    @staticmethod
    def token(html):
        match = TOKEN_RE.search(html)
        return match.group(1) if match else ""

    def wait_ready(self, seconds=90, interval=2):
        deadline = time.time() + seconds
        while time.time() < deadline:
            try:
                resp = self.get("/login.php", timeout=5)
                if resp.status_code < 500 and LOGIN_RE.search(resp.text):
                    return True
            except requests.RequestException:
                pass
            time.sleep(interval)
        return False

    def setup_db(self):
        page = self.get("/setup.php")
        token = self.token(page.text)
        resp = self.post(
            "/setup.php",
            data={"create_db": "Create / Reset Database", "user_token": token},
        )
        return "Setup successful" in resp.text or resp.status_code in (200, 302)

    def login(self):
        page = self.get("/login.php")
        token = self.token(page.text)
        self.post(
            "/login.php",
            data={
                "username": self.user,
                "password": self.password,
                "Login": "Login",
                "user_token": token,
            },
        )
        if not self.logged_in():
            raise DvwaError("login failed, check DVWA_USER and DVWA_PASSWORD")

    def logged_in(self):
        resp = self.get("/index.php")
        return "logout.php" in resp.text.lower()

    def set_security(self, level="low"):
        page = self.get("/security.php")
        token = self.token(page.text)
        self.post(
            "/security.php",
            data={"security": level, "seclev_submit": "Submit", "user_token": token},
        )
        return level in self.get("/security.php").text
