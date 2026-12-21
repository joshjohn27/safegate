#!/usr/bin/env python3
"""
SafeGate - a free, open-source, password-protected content filter.

How it works
------------
SafeGate runs a small DNS server on your computer (127.0.0.1) and points your
system's DNS at it. Every website lookup passes through SafeGate first:

  1. Allow-list        -> always allowed (you add these, password required)
  2. Blocked TLDs      -> .xxx .porn .sex .adult
  3. Block-list        -> built-in list + a big community list you can update
  4. Keyword filter    -> hostnames containing obvious adult keywords
  5. Everything else   -> forwarded to CleanBrowsing's "Family" DNS filter,
                          which blocks adult sites, proxies/VPN sites and
                          enforces SafeSearch on Google, Bing and YouTube.

A background watchdog re-applies the DNS settings every minute, so changing
them by hand is quickly undone. Changing the settings (pausing, disabling,
allow-listing, uninstalling...) requires the SafeGate password.

Only the standard library is used. Python 3.8+ required.

Usage (run as Administrator on Windows / with sudo on macOS and Linux):
    safegate.py setup            first-time install
    safegate.py status           show protection status
    safegate.py panel            open the web control panel (http://localhost:8787)
    safegate.py images on|off    block all images in Chrome/Edge/Brave (off needs password)
    safegate.py disable [-m 30]  pause protection (password) for N minutes
    safegate.py enable           resume protection
    safegate.py allow site.com   allow-list a site (password)
    safegate.py unallow site.com remove from allow-list (password)
    safegate.py block site.com   add a site to the block-list
    safegate.py unblock site.com remove a custom block (password)
    safegate.py test site.com    show how SafeGate would treat a site
    safegate.py report [-d 7]    show blocked attempts
    safegate.py update-blocklist download the latest community block-list
    safegate.py change-password  change the password
    safegate.py uninstall        remove SafeGate (password)
"""

import argparse
import collections
import getpass
import hashlib
import hmac
import http.server
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime, timedelta

VERSION = "1.4.2"
SYSTEM = platform.system()
FROZEN = bool(getattr(sys, "frozen", False))      # True inside the packaged .exe

# A windowed .exe has no console, so print() would crash without this.
for _stream in ("stdout", "stderr"):
    if getattr(sys, _stream) is None:
        setattr(sys, _stream, open(os.devnull, "w"))

# --------------------------------------------------------------------------
# Paths / constants
# --------------------------------------------------------------------------
if SYSTEM == "Windows":
    DEFAULT_HOME = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "SafeGate")
elif SYSTEM == "Darwin":
    DEFAULT_HOME = "/Library/Application Support/SafeGate"
else:
    DEFAULT_HOME = "/var/lib/safegate"

HOME = os.environ.get("SAFEGATE_HOME", DEFAULT_HOME)
PORT = int(os.environ.get("SAFEGATE_PORT", "53"))
WEB_PORT = int(os.environ.get("SAFEGATE_WEB_PORT", "8787"))
CONFIG_PATH = os.path.join(HOME, "config.json")
BLOCKLIST_PATH = os.path.join(HOME, "blocklist.txt")
LOG_PATH = os.path.join(HOME, "blocked.log")
DNS_BACKUP_PATH = os.path.join(HOME, "dns_backup.json")
INSTALLED_SCRIPT = os.path.join(HOME, "safegate.py")

BLOCKLIST_URL = ("https://raw.githubusercontent.com/StevenBlack/hosts/"
                 "master/alternates/porn-only/hosts")

DEFAULT_CONFIG = {
    "password_salt": None,
    "password_hash": None,
    "iterations": 200_000,
    "failed_attempts": 0,
    "locked_until": 0,
    "enabled": True,          # False = disabled until `enable` is run
    "paused_until": 0,        # unix time; protection resumes automatically
    "allow": [],
    "block": [],
    "block_images": False,    # strict mode: browsers show no images (allow-list excepted)
    "block_image_search": False,  # balanced mode: Google/Bing/DuckDuckGo image search pages are blocked
    "tamper_protection": False,  # Windows: lock SafeGate's files and task so only the password removes it
    "last_list_update": 0,
    # CleanBrowsing "Family" filter: adult + proxy/VPN blocking + SafeSearch.
    "upstream": ["185.228.168.168", "185.228.169.168"],
    # Used only while protection is paused.
    "bypass_upstream": ["1.1.1.1", "8.8.8.8"],
    "blocklist_url": BLOCKLIST_URL,
}

BLOCKED_TLDS = {"xxx", "porn", "sex", "adult", "sexy"}

# Obvious adult keywords. Kept short on purpose to limit false positives;
# anything wrongly caught can be fixed with `safegate.py allow`.
KEYWORDS = ("porn", "hentai", "xvideos", "xnxx", "xhamster", "redtube",
            "youporn", "brazzers", "chaturbate", "onlyfans", "camgirl",
            "livejasmin", "stripchat", "bangbros", "spankbang")

BUILTIN_BLOCK = {
    "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
    "youporn.com", "onlyfans.com", "chaturbate.com", "stripchat.com",
    "spankbang.com", "brazzers.com", "eporner.com", "tube8.com", "rule34.xxx",
    "e621.net", "nhentai.net", "motherless.com", "livejasmin.com",
}

# Encrypted-DNS (DoH) providers: blocking them stops browsers from tunnelling
# around SafeGate. (Firefox's "canary" domain tells it to keep DoH off.)
DOH_HOSTS = {
    "dns.google", "dns.google.com", "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com",
    "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io", "doh.dns.sb",
    "dns.adguard.com", "doh.mullvad.net", "dns64.dns.google",
}
DOH_CANARY = "use-application-dns.net"


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
class SafeGateError(Exception):
    """A problem the user should be told about in plain words."""


def die(msg, code=1):
    raise SafeGateError(msg)


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def is_admin():
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def require_admin():
    if not is_admin():
        if os.name == "nt":
            die("please run this from an Administrator Command Prompt/PowerShell.")
        die("please run this with sudo (root).")


def parse_domain(s):
    s = s.strip().lower()
    s = s.split("://")[-1].split("/")[0].split(":")[0].strip(".")
    if s.startswith("www."):
        s = s[4:]
    ok = s and "." in s and all(c.isalnum() or c in "-._" for c in s)
    if not ok:
        raise ValueError(f"'{s}' doesn't look like a valid domain (example: example.com)")
    return s


def norm_domain(s):
    try:
        return parse_domain(s)
    except ValueError as e:
        die(str(e))


def suffixes(name):
    """a.b.example.com -> a.b.example.com, b.example.com, example.com"""
    labels = name.split(".")
    for i in range(len(labels) - 1):
        yield ".".join(labels[i:])


# --------------------------------------------------------------------------
# Config + password
# --------------------------------------------------------------------------
def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    return cfg


def save_config(cfg):
    os.makedirs(HOME, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


def secure_home():
    os.makedirs(HOME, exist_ok=True)
    if os.name == "nt":
        # SYSTEM and Administrators only (locale-independent SIDs).
        run(["icacls", HOME, "/inheritance:r", "/grant:r",
             "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
    else:
        os.chmod(HOME, 0o700)


def _hash(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)


def set_password(cfg, password):
    salt = os.urandom(16)
    cfg["password_salt"] = salt.hex()
    cfg["password_hash"] = _hash(password, salt, cfg["iterations"]).hex()


_cfg_lock = threading.RLock()


def verify_password(cfg, pw):
    """Check a password. Returns (ok, error_message). Applies the lock-out."""
    now = time.time()
    if cfg["locked_until"] > now:
        return False, f"Too many wrong passwords. Try again in {int(cfg['locked_until'] - now)}s."
    expected = bytes.fromhex(cfg["password_hash"])
    actual = _hash(pw, bytes.fromhex(cfg["password_salt"]), cfg["iterations"])
    if hmac.compare_digest(expected, actual):
        if cfg["failed_attempts"]:
            cfg["failed_attempts"] = 0
            save_config(cfg)
        return True, ""
    cfg["failed_attempts"] += 1
    if cfg["failed_attempts"] >= 5:
        cfg["failed_attempts"] = 0
        cfg["locked_until"] = now + 300
        save_config(cfg)
        return False, "Wrong password. Locked for 5 minutes."
    save_config(cfg)
    return False, "Wrong password."


def require_password(prompt="SafeGate password: "):
    """Admin check + password check with lock-out after 5 wrong tries."""
    require_admin()
    cfg = load_config()
    if not cfg["password_hash"]:
        die("SafeGate isn't set up yet. Run: safegate.py setup")
    if cfg["locked_until"] > time.time():
        die(f"too many wrong passwords. Try again in {int(cfg['locked_until'] - time.time())}s.")
    ok, err = verify_password(cfg, getpass.getpass(prompt))
    if not ok:
        die(err[0].lower() + err[1:])
    return cfg


def prompt_new_password():
    while True:
        p1 = getpass.getpass("Choose a SafeGate password (8+ chars): ")
        if len(p1) < 8:
            print("Too short - use at least 8 characters.")
            continue
        if p1 != getpass.getpass("Confirm password: "):
            print("Passwords didn't match.")
            continue
        return p1


# --------------------------------------------------------------------------
# Filtering logic
# --------------------------------------------------------------------------
class Config:
    """Cached config that reloads when the file changes."""
    def __init__(self):
        self._data, self._mtime, self._checked = None, None, 0.0

    def get(self):
        now = time.time()
        if self._data is None or now - self._checked > 2:
            self._checked = now
            try:
                m = os.stat(CONFIG_PATH).st_mtime_ns
            except OSError:
                m = None
            if self._data is None or m != self._mtime:
                self._data, self._mtime = load_config(), m
        return self._data


def is_active(cfg):
    return cfg["enabled"] and time.time() >= cfg["paused_until"]


class Filter:
    def __init__(self, config):
        self.config = config
        self._domains = set()
        self._mtime = None
        self._checked = 0.0

    def _reload(self):
        now = time.time()
        if now - self._checked < 5 and self._mtime is not None:
            return
        self._checked = now
        try:
            m = os.stat(BLOCKLIST_PATH).st_mtime_ns
        except OSError:
            m = -1
        if m == self._mtime:
            return
        self._mtime = m
        domains = set()
        try:
            with open(BLOCKLIST_PATH, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.split("#", 1)[0].strip().lower()
                    if not line:
                        continue
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
                        d = parts[1]
                    elif len(parts) == 1:
                        d = parts[0]
                    else:
                        continue
                    if "." in d and d not in ("localhost", "localhost.localdomain"):
                        domains.add(d)
        except OSError:
            pass
        self._domains = domains

    def size(self):
        self._reload()
        return len(self._domains)

    def check(self, name):
        """Return None if allowed, 'canary' for the DoH canary, else a reason."""
        name = name.lower().rstrip(".")
        if not name:
            return None
        cfg = self.config.get()
        allow = set(cfg["allow"])
        for s in suffixes(name):
            if s in allow:
                return None
        if name == DOH_CANARY:
            return "canary"
        if name in DOH_HOSTS:
            return "encrypted-dns"
        if name.rsplit(".", 1)[-1] in BLOCKED_TLDS:
            return "tld"
        self._reload()
        custom = set(cfg["block"])
        for s in suffixes(name):
            if s in BUILTIN_BLOCK or s in custom or s in self._domains:
                return "blocklist"
        for kw in KEYWORDS:
            if kw in name:
                return "keyword"
        return None


# --------------------------------------------------------------------------
# DNS wire format
# --------------------------------------------------------------------------
def parse_question(data):
    """Return (name, qtype, qclass, end_offset) or None."""
    if len(data) < 17:
        return None
    flags, qd = struct.unpack("!HH", data[2:6])
    if flags & 0x8000 or ((flags >> 11) & 0xF) != 0 or qd != 1:
        return None
    i, labels = 12, []
    while True:
        if i >= len(data):
            return None
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:
            return None
        i += 1
        labels.append(data[i:i + n].decode("ascii", "ignore"))
        i += n
    if i + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[i:i + 4])
    return ".".join(labels).lower(), qtype, qclass, i + 4


def build_response(query, qend, rcode, answer=b""):
    flags = struct.unpack("!H", query[2:4])[0]
    new_flags = 0x8000 | 0x0080 | (flags & 0x0100) | rcode      # QR + RA + RD
    header = query[:2] + struct.pack("!HHHHH", new_flags, 1, 1 if answer else 0, 0, 0)
    return header + query[12:qend] + answer


def block_answer(qtype):
    rdata = b"\x00" * 4 if qtype == 1 else b"\x00" * 16 if qtype == 28 else None
    if rdata is None:
        return None
    return b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(rdata)) + rdata


def make_query(name, qtype=1):
    hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return hdr + q + struct.pack("!HH", qtype, 1)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def forward(data, servers, tcp=False):
    for server in servers:
        try:
            if tcp:
                with socket.create_connection((server, 53), timeout=3) as s:
                    s.sendall(struct.pack("!H", len(data)) + data)
                    n = struct.unpack("!H", recv_exact(s, 2))[0]
                    return recv_exact(s, n)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.sendto(data, (server, 53))
                while True:
                    resp, _ = s.recvfrom(65535)
                    if resp[:2] == data[:2]:
                        return resp
        except OSError:
            continue
    return None


# --------------------------------------------------------------------------
# Query handling + logging
# --------------------------------------------------------------------------
CONFIG = Config()
FILTER = Filter(CONFIG)
_log_lock = threading.Lock()
_last_logged = {}


def log_block(name, reason):
    now = time.time()
    if now - _last_logged.get(name, 0) < 30:
        return
    _last_logged[name] = now
    name = re.sub(r"[^a-z0-9._-]", "?", name)[:253]
    line = f"{datetime.now().isoformat(timespec='seconds')}\t{name}\t{reason}\n"
    with _log_lock:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass


def handle_query(data, tcp=False):
    cfg = CONFIG.get()
    active = is_active(cfg)
    parsed = parse_question(data)
    if parsed and active:
        name, qtype, qclass, qend = parsed
        reason = FILTER.check(name)
        if reason == "canary":
            return build_response(data, qend, 3)          # NXDOMAIN
        if reason:
            log_block(name, reason)
            ans = block_answer(qtype) if qclass == 1 else None
            if ans:
                return build_response(data, qend, 0, ans)
            return build_response(data, qend, 3)
    servers = cfg["upstream"] if active else cfg["bypass_upstream"]
    resp = forward(data, servers, tcp)
    if resp is None and parsed:
        return build_response(data, parsed[3], 2)         # SERVFAIL
    return resp


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            resp = handle_query(data)
        except Exception:
            resp = None
        if resp:
            sock.sendto(resp, self.client_address)


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            while True:
                n = struct.unpack("!H", recv_exact(self.request, 2))[0]
                data = recv_exact(self.request, n)
                resp = handle_query(data, tcp=True)
                if not resp:
                    return
                self.request.sendall(struct.pack("!H", len(resp)) + resp)
        except Exception:
            return


class _UDP4(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True


class _UDP6(_UDP4):
    address_family = socket.AF_INET6


class _TCP4(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class _TCP6(_TCP4):
    address_family = socket.AF_INET6


def start_servers():
    servers = []
    for cls, handler, addr, required in (
        (_UDP4, _UDPHandler, "127.0.0.1", True),
        (_TCP4, _TCPHandler, "127.0.0.1", True),
        (_UDP6, _UDPHandler, "::1", False),
        (_TCP6, _TCPHandler, "::1", False),
    ):
        try:
            srv = cls((addr, PORT), handler)
        except OSError as e:
            if required:
                die(f"cannot listen on {addr}:{PORT} ({e}). "
                    "Is another DNS service (dnsmasq, Pi-hole...) using port 53?")
            continue
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    return servers


def self_test(name="xvideos.com"):
    """Ask the local SafeGate server about a blocked site."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.sendto(make_query(name), ("127.0.0.1", PORT))
            resp, _ = s.recvfrom(4096)
        return resp[-4:] == b"\x00\x00\x00\x00" and struct.unpack("!H", resp[6:8])[0] >= 1
    except OSError:
        return False


# --------------------------------------------------------------------------
# System DNS configuration (per OS)
# --------------------------------------------------------------------------
def _ps(script):
    return run(["powershell", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-Command", script])


def _read_backup():
    try:
        with open(DNS_BACKUP_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _write_backup(obj):
    with open(DNS_BACKUP_PATH, "w", encoding="utf-8") as f:
        json.dump(obj, f)


# ---- Windows
def _win_apply():
    if _read_backup() is None:
        r = _ps("Get-DnsClientServerAddress -AddressFamily IPv4 | "
                "Select-Object InterfaceIndex,ServerAddresses | ConvertTo-Json -Compress")
        try:
            data = json.loads(r.stdout or "[]")
        except ValueError:
            data = []
        if isinstance(data, dict):
            data = [data]
        _write_backup(data)
    _ps("Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object { "
        "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex "
        "-ServerAddresses ('127.0.0.1','::1') }")


def _win_restore():
    backup = _read_backup() or []
    saved = {int(i["InterfaceIndex"]): i.get("ServerAddresses") or [] for i in backup}
    r = _ps("(Get-NetAdapter).ifIndex | ConvertTo-Json -Compress")
    try:
        idx = json.loads(r.stdout or "[]")
    except ValueError:
        idx = []
    if isinstance(idx, int):
        idx = [idx]
    for i in idx:
        addrs = [a for a in saved.get(i, []) if a not in ("127.0.0.1", "::1")]
        if addrs:
            quoted = ",".join(f"'{a}'" for a in addrs)
            _ps(f"Set-DnsClientServerAddress -InterfaceIndex {i} -ServerAddresses ({quoted})")
        else:
            _ps(f"Set-DnsClientServerAddress -InterfaceIndex {i} -ResetServerAddresses")


# ---- macOS
def _mac_services():
    out = run(["networksetup", "-listallnetworkservices"]).stdout.splitlines()[1:]
    return [l.strip() for l in out if l.strip() and not l.startswith("*")]


def _mac_apply():
    if _read_backup() is None:
        backup = {}
        for s in _mac_services():
            out = run(["networksetup", "-getdnsservers", s]).stdout.strip()
            backup[s] = [] if "aren't any" in out else out.splitlines()
        _write_backup(backup)
    for s in _mac_services():
        run(["networksetup", "-setdnsservers", s, "127.0.0.1", "::1"])


def _mac_restore():
    backup = _read_backup() or {}
    for s in _mac_services():
        servers = [a for a in backup.get(s, []) if a not in ("127.0.0.1", "::1")]
        run(["networksetup", "-setdnsservers", s] + (servers or ["Empty"]))


# ---- Linux
_RESOLV = "/etc/resolv.conf"
_RESOLV_WANTED = "# Managed by SafeGate\nnameserver 127.0.0.1\nnameserver ::1\n"


def _linux_apply():
    if _read_backup() is None:
        if os.path.islink(_RESOLV):
            _write_backup({"symlink": os.readlink(_RESOLV)})
        else:
            try:
                with open(_RESOLV, "r") as f:
                    _write_backup({"content": f.read()})
            except OSError:
                _write_backup({"content": ""})
    try:
        if not os.path.islink(_RESOLV):
            with open(_RESOLV, "r") as f:
                if f.read() == _RESOLV_WANTED:
                    return
        if os.path.lexists(_RESOLV):
            os.unlink(_RESOLV)
        with open(_RESOLV, "w") as f:
            f.write(_RESOLV_WANTED)
    except OSError as e:
        print(f"SafeGate: could not update {_RESOLV}: {e}", file=sys.stderr)


def _linux_restore():
    backup = _read_backup() or {}
    try:
        if os.path.lexists(_RESOLV):
            os.unlink(_RESOLV)
        if "symlink" in backup:
            os.symlink(backup["symlink"], _RESOLV)
        else:
            with open(_RESOLV, "w") as f:
                f.write(backup.get("content") or "nameserver 1.1.1.1\nnameserver 8.8.8.8\n")
    except OSError as e:
        print(f"SafeGate: could not restore {_RESOLV}: {e}", file=sys.stderr)


def apply_dns():
    {"Windows": _win_apply, "Darwin": _mac_apply}.get(SYSTEM, _linux_apply)()


def restore_dns():
    {"Windows": _win_restore, "Darwin": _mac_restore}.get(SYSTEM, _linux_restore)()
    try:
        os.remove(DNS_BACKUP_PATH)
    except OSError:
        pass


# --------------------------------------------------------------------------
# Image blocking (strict mode) - done with browser policies
# --------------------------------------------------------------------------
# Chrome, Edge, Brave and Chromium obey the "DefaultImagesSetting" policy
# (2 = no site may show images). SafeGate sets it where the user can't undo it
# without administrator rights, re-applies it every few seconds, and lets sites
# on the allow-list ("ImagesAllowedForUrls") keep their images.
# Firefox, Opera and Vivaldi have no equivalent policy, so they are not covered.
_WIN_POLICY_KEYS = (
    ("Google Chrome", r"SOFTWARE\Policies\Google\Chrome"),
    ("Microsoft Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
    ("Brave", r"SOFTWARE\Policies\BraveSoftware\Brave"),
    ("Chromium", r"SOFTWARE\Policies\Chromium"),
)
_LINUX_POLICY_DIRS = (
    "/etc/opt/chrome/policies/managed",
    "/etc/chromium/policies/managed",
    "/etc/opt/edge/policies/managed",
    "/etc/brave/policies/managed",
)
_POLICY_FILE = "safegate-images.json"
_IMG_VALUE = "DefaultImagesSetting"
_IMG_ALLOW_KEY = "ImagesAllowedForUrls"
_BLOCKLIST_KEY = "URLBlocklist"
_LIST_KEYS = (_IMG_ALLOW_KEY, _BLOCKLIST_KEY)

# Image-search pages, blocked inside Chrome, Edge and Brave. Normal web search still works.
# (Chrome's URL rules match the address start; "?tbm=isch" matches that query setting in any order.)
IMAGE_SEARCH_BLOCKS = [
    f"{h}{rest}"
    for h in ("google.com", "google.ca", "google.co.uk", "google.com.au", "google.co.in", "google.de")
    for rest in ("/imghp", "/images", "/search?tbm=isch", "/search?udm=2")
] + [
    "images.google.com", "bing.com/images", "bing.com/videos",
    "duckduckgo.com/?iax=images", "duckduckgo.com/?ia=images",
    "images.search.yahoo.com", "search.yahoo.com/search/images",
]


def images_supported():
    return SYSTEM in ("Windows", "Linux")


def want_image_block(cfg):
    """Images are blocked only while strict mode is on AND protection is active."""
    return bool(cfg.get("block_images")) and is_active(cfg)


def image_exceptions(cfg):
    return sorted({"[*.]" + d for d in cfg["allow"]})


def _log_problem(msg):
    """Write problems to a file the person can find (the windowed app has no console)."""
    try:
        os.makedirs(HOME, exist_ok=True)
        with open(os.path.join(HOME, "problems.log"), "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def _win_views():
    import winreg
    return (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY)


def want_image_search_block(cfg):
    """Image search pages (Google Images and friends) are blocked while that option is on AND protection is active."""
    return bool(cfg.get("block_image_search")) and is_active(cfg)


def desired_policies(cfg):
    """The browser settings SafeGate wants right now, as {setting name: value}."""
    want = {}
    if want_image_block(cfg):
        want[_IMG_VALUE] = 2
        ex = image_exceptions(cfg)
        if ex:
            want[_IMG_ALLOW_KEY] = ex
    if want_image_search_block(cfg):
        want[_BLOCKLIST_KEY] = list(IMAGE_SEARCH_BLOCKS)
    return want


def _win_read_state(path, view):
    """Read back what is really in the registry, as {setting name: value}."""
    import winreg
    state = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | view) as key:
            try:
                state[_IMG_VALUE] = winreg.QueryValueEx(key, _IMG_VALUE)[0]
            except OSError:
                pass
            for name in _LIST_KEYS:
                try:
                    with winreg.OpenKey(key, name, 0, winreg.KEY_READ | view) as sub:
                        i, found = 0, {}
                        while True:
                            try:
                                n, v, _t = winreg.EnumValue(sub, i)
                            except OSError:
                                break
                            found[n] = v
                            i += 1
                        state[name] = [found[k] for k in sorted(found, key=lambda x: (len(x), x))]
                except OSError:
                    pass
    except OSError:
        pass
    return state


def _win_set_policies(want):
    import winreg
    changed = False
    for _name, path in _WIN_POLICY_KEYS:
        for view in _win_views():
            access = winreg.KEY_READ | winreg.KEY_WRITE | view
            have = _win_read_state(path, view)
            if have == want:
                continue
            try:
                if want:
                    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, access)
                else:
                    key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access)
                with key:
                    if _IMG_VALUE in want:
                        if have.get(_IMG_VALUE) != 2:
                            winreg.SetValueEx(key, _IMG_VALUE, 0, winreg.REG_DWORD, 2)
                    elif _IMG_VALUE in have:
                        winreg.DeleteValue(key, _IMG_VALUE)
                    for name in _LIST_KEYS:
                        if have.get(name) == want.get(name):
                            continue
                        if name in have:
                            winreg.DeleteKeyEx(key, name, view)
                        if want.get(name):
                            with winreg.CreateKeyEx(key, name, 0, access) as sub:
                                for i, pat in enumerate(want[name], 1):
                                    winreg.SetValueEx(sub, str(i), 0, winreg.REG_SZ, pat)
                changed = True
            except OSError as e:
                _log_problem(f"Browser setting for {_name} could not be written: {e}")
    return changed


def _linux_set_policies(want):
    root = os.environ.get("SAFEGATE_POLICY_ROOT", "")
    changed = False
    for d in _LINUX_POLICY_DIRS:
        path = os.path.join(root + d, _POLICY_FILE)
        if want:
            text = json.dumps(want, indent=2)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    if f.read() == text:
                        continue
            except OSError:
                pass
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path, 0o644)                      # browsers run as the user and must read it
            changed = True
        elif os.path.exists(path):
            os.remove(path)
            changed = True
    return changed


def sync_image_policy(cfg=None):
    """Make the browsers' picture settings match the choices. Returns True if anything changed."""
    cfg = cfg or load_config()
    want = desired_policies(cfg)
    try:
        if SYSTEM == "Windows":
            return _win_set_policies(want)
        if SYSTEM == "Linux":
            return _linux_set_policies(want)
    except Exception as e:
        _log_problem(f"Could not update the browsers' picture settings: {e}")
    return False


def remove_image_policy():
    cfg = dict(load_config())
    cfg["block_images"] = False
    cfg["block_image_search"] = False
    return sync_image_policy(cfg)


def image_check(cfg=None):
    """Plain-language check of whether the picture settings are really in place.
    Returns a list of {"browser", "ok", "note"} for each browser found."""
    cfg = cfg or load_config()
    want = desired_policies(cfg)
    covered, _other = detect_browsers()
    rows = []

    def describe(state, name):
        ok = all(state.get(k) == v for k, v in want.items())
        parts = []
        if _IMG_VALUE in want:
            parts.append("Pictures are hidden." if state.get(_IMG_VALUE) == 2 else "The picture setting did not save.")
        if _BLOCKLIST_KEY in want:
            parts.append("Image search is blocked." if state.get(_BLOCKLIST_KEY) == want[_BLOCKLIST_KEY]
                         else "The image-search block did not save.")
        note = " ".join(parts)
        if not ok:
            note += " See problems.log in the SafeGate folder."
        if ok and name == "Microsoft Edge":
            note += (" If Edge is signed in with a Microsoft account it may ignore this. "
                     "Use Chrome or Brave if you still see pictures.")
        return ok, note

    if not want:
        return rows
    if SYSTEM == "Windows":
        for name, path in _WIN_POLICY_KEYS:
            if name in covered:
                ok, note = describe(_win_read_state(path, _win_views()[0]), name)
                rows.append({"browser": name, "ok": ok, "note": note})
    elif SYSTEM == "Linux":
        root = os.environ.get("SAFEGATE_POLICY_ROOT", "")
        for d in _LINUX_POLICY_DIRS:
            p = os.path.join(root + d, _POLICY_FILE)
            try:
                with open(p, encoding="utf-8") as f:
                    state = json.load(f)
            except (OSError, ValueError):
                state = {}
            label = ("Edge" if "edge" in d else "Brave" if "brave" in d else "Chromium" if "chromium" in d else "Chrome")
            ok, note = describe(state, label)
            if state or True:
                rows.append({"browser": label, "ok": ok, "note": note})
    return rows


def close_browsers():
    """Close Chrome, Edge and Brave so the picture setting takes effect. Unsaved work in them is lost."""
    if SYSTEM != "Windows":
        return
    for exe in ("chrome.exe", "msedge.exe", "brave.exe"):
        run(["taskkill", "/F", "/IM", exe])


def detect_browsers():
    """Return (covered, not_covered): browser names found on this computer."""
    def found(paths):
        return any(p and os.path.exists(p) for p in paths)
    if SYSTEM == "Windows":
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        la = os.environ.get("LOCALAPPDATA", "")
        j = os.path.join
        covered = {
            "Google Chrome": [j(pf, "Google", "Chrome", "Application", "chrome.exe"),
                              j(pf86, "Google", "Chrome", "Application", "chrome.exe"),
                              la and j(la, "Google", "Chrome", "Application", "chrome.exe")],
            "Microsoft Edge": [j(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
                               j(pf, "Microsoft", "Edge", "Application", "msedge.exe")],
            "Brave": [j(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                      j(pf86, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                      la and j(la, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")],
        }
        other = {
            "Firefox": [j(pf, "Mozilla Firefox", "firefox.exe"), j(pf86, "Mozilla Firefox", "firefox.exe")],
            "Opera": [la and j(la, "Programs", "Opera", "opera.exe"),
                      la and j(la, "Programs", "Opera GX", "opera.exe"), j(pf, "Opera", "opera.exe")],
            "Vivaldi": [la and j(la, "Vivaldi", "Application", "vivaldi.exe"),
                        j(pf, "Vivaldi", "Application", "vivaldi.exe")],
        }
    else:
        w = shutil.which
        covered = {"Google Chrome": [w("google-chrome")], "Chromium": [w("chromium") or w("chromium-browser")],
                   "Microsoft Edge": [w("microsoft-edge")], "Brave": [w("brave-browser")]}
        other = {"Firefox": [w("firefox")]}
    return ([n for n, ps in covered.items() if found(ps)],
            [n for n, ps in other.items() if found(ps)])


# --------------------------------------------------------------------------
# Auto-start service (per OS)
# --------------------------------------------------------------------------
SERVICE_NAME = "safegate"
UNIT_PATH = "/etc/systemd/system/safegate.service"
PLIST_PATH = "/Library/LaunchDaemons/com.safegate.plist"


def program_path():
    """Where the installed copy of SafeGate lives."""
    return os.path.join(HOME, "SafeGate.exe") if FROZEN else INSTALLED_SCRIPT


def service_command():
    """The command the OS service runs at startup."""
    return [program_path(), "run"] if FROZEN else [sys.executable, INSTALLED_SCRIPT, "run"]


_CLEANUP_CMD = r"""@echo off
schtasks /End /TN SafeGate
schtasks /Delete /TN SafeGate /F
taskkill /F /IM SafeGate.exe
ping -n 4 127.0.0.1 >nul
takeown /f "{home}" /r /d y
icacls "{home}" /grant *S-1-5-32-544:(OI)(CI)F /t
rmdir /s /q "{home}"
for %%K in (Google\Chrome Microsoft\Edge BraveSoftware\Brave Chromium) do (
  reg delete "HKLM\SOFTWARE\Policies\%%K" /v DefaultImagesSetting /f /reg:64
  reg delete "HKLM\SOFTWARE\Policies\%%K\ImagesAllowedForUrls" /f /reg:64
  reg delete "HKLM\SOFTWARE\Policies\%%K\URLBlocklist" /f /reg:64
)
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SafeGate" /f /reg:64
del "%PUBLIC%\Desktop\SafeGate.lnk" "%ProgramData%\Microsoft\Windows\Start Menu\Programs\SafeGate.lnk"
"""


def system_cleanup(wait=30):
    """Last resort for a leftover, locked copy: run the clean-up as SYSTEM through a one-time task.
    Only used when SafeGate is not set up (no password exists), so no protection is bypassed."""
    if SYSTEM != "Windows":
        return
    script = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp", "safegate_cleanup.cmd")
    with open(script, "w", encoding="ascii") as f:
        f.write(_CLEANUP_CMD.format(home=HOME))
    run(["schtasks", "/Create", "/TN", "SafeGateCleanup", "/TR", f'"{script}"', "/SC", "ONCE",
         "/ST", "00:00", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F"])
    run(["schtasks", "/Run", "/TN", "SafeGateCleanup"])
    for _ in range(wait):
        time.sleep(1)
        if not os.path.exists(program_path()):
            break
    run(["schtasks", "/Delete", "/TN", "SafeGateCleanup", "/F"])
    try:
        os.remove(script)
    except OSError:
        pass


def clear_leftovers():
    """A new install finds an old, unfinished or half-removed copy (still running or locked).
    Stop it, give the folder back to the administrator and put the internet settings back."""
    if SYSTEM != "Windows" or not os.path.isdir(HOME):
        return
    run(["schtasks", "/End", "/TN", "SafeGate"])
    run(["schtasks", "/Delete", "/TN", "SafeGate", "/F"])
    run(["taskkill", "/F", "/IM", "SafeGate.exe"])
    time.sleep(2)
    _unlock_folder()
    try:
        restore_dns()
    except Exception as e:
        _log_problem(f"restore_dns while cleaning up: {e}")
    try:                                    # still there and locked? clean up as SYSTEM
        if os.path.exists(program_path()):
            os.remove(program_path())
    except OSError:
        system_cleanup()


def diagnose_install():
    """A short text report for when an install fails, so the cause can be found."""
    lines = [f"SafeGate {VERSION}, frozen={FROZEN}, admin={is_admin()}, os={platform.platform()}",
             f"folder exists: {os.path.isdir(HOME)}, program exists: {os.path.exists(program_path())}"]
    if SYSTEM == "Windows":
        for title, cmd in (("folder permissions", ["icacls", HOME]),
                           ("program permissions", ["icacls", program_path()]),
                           ("running copies", ["tasklist", "/FI", "IMAGENAME eq SafeGate.exe"]),
                           ("background task", ["schtasks", "/Query", "/TN", "SafeGate"])):
            try:
                r = run(cmd)
                lines.append(f"--- {title} ---\n" + ((r.stdout or "") + (r.stderr or "")).strip()[:600])
            except Exception as e:
                lines.append(f"--- {title}: {e}")
    text = "\n".join(lines)
    _log_problem("Install failed. Details:\n" + text)
    return text


def deploy_program():
    """Copy SafeGate into its protected data folder."""
    src = sys.executable if FROZEN else os.path.abspath(__file__)
    dst = program_path()
    if os.path.abspath(src).lower() != os.path.abspath(dst).lower():
        try:
            shutil.copy2(src, dst)
        except PermissionError:
            # A running program can't be overwritten, but Windows lets it be renamed.
            try:
                aside = dst + ".old"
                if os.path.exists(aside):
                    os.remove(aside)
                os.replace(dst, aside)
                shutil.copy2(src, dst)
                return
            except OSError:
                pass
            clear_leftovers()
            os.makedirs(HOME, exist_ok=True)
            shutil.copy2(src, dst)
    if SYSTEM == "Windows" and FROZEN:
        # Everyday users (not only administrators) must be able to open the SafeGate app icon.
        run(["icacls", dst, "/grant", "*S-1-5-32-545:(RX)"])


def install_service():
    cmd = service_command()
    args_str = " ".join(f'"{c}"' for c in cmd[1:])
    if SYSTEM == "Windows":
        q = lambda t: t.replace("'", "''")
        script = (
            f"$a = New-ScheduledTaskAction -Execute '{q(cmd[0])}' "
            f"-Argument '{q(args_str)}'; "
            "$t1 = New-ScheduledTaskTrigger -AtStartup; "
            # second trigger: every minute. If SafeGate was killed, this starts it again.
            "$t2 = New-ScheduledTaskTrigger -Once -At (Get-Date) "
            "-RepetitionInterval (New-TimeSpan -Minutes 1) "
            "-RepetitionDuration (New-TimeSpan -Days 3650); "
            "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; "
            "$s = New-ScheduledTaskSettingsSet -RestartCount 999 "
            "-RestartInterval (New-TimeSpan -Minutes 1) "
            "-ExecutionTimeLimit (New-TimeSpan -Seconds 0) "   # 0 = never auto-stop (default is 72h!)
            "-MultipleInstances IgnoreNew -StartWhenAvailable "
            "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; "
            "Register-ScheduledTask -TaskName 'SafeGate' -Action $a -Trigger @($t1,$t2) "
            "-Principal $p -Settings $s -Force | Out-Null")
        r = _ps(script)
        if r.returncode:
            print("  (advanced startup task failed; using the basic one)\n  " + (r.stderr or "").strip()[:200])
            tr = " ".join(f'"{c}"' for c in cmd)
            run(["schtasks", "/Delete", "/TN", "SafeGate", "/F"])
            r = run(["schtasks", "/Create", "/TN", "SafeGate", "/TR", tr, "/SC", "ONSTART",
                     "/RU", "SYSTEM", "/RL", "HIGHEST", "/F"])
            if r.returncode:
                die("could not create the startup task: " + (r.stderr or r.stdout))
        run(["schtasks", "/Run", "/TN", "SafeGate"])
    elif SYSTEM == "Darwin":
        args = "".join(f"<string>{c}</string>" for c in cmd)
        with open(PLIST_PATH, "w") as f:
            f.write('<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                    '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                    '<plist version="1.0"><dict>'
                    '<key>Label</key><string>com.safegate</string>'
                    f'<key>ProgramArguments</key><array>{args}</array>'
                    '<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>'
                    '</dict></plist>\n')
        run(["launchctl", "unload", PLIST_PATH])
        run(["launchctl", "load", "-w", PLIST_PATH])
    else:
        with open(UNIT_PATH, "w") as f:
            f.write("[Unit]\nDescription=SafeGate content filter\nAfter=network.target\n\n"
                    f"[Service]\nExecStart={' '.join(cmd)}\nRestart=always\nRestartSec=2\n\n"
                    "[Install]\nWantedBy=multi-user.target\n")
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "--now", SERVICE_NAME])


def remove_service():
    if SYSTEM == "Windows":
        run(["schtasks", "/End", "/TN", "SafeGate"])
        run(["schtasks", "/Delete", "/TN", "SafeGate", "/F"])
    elif SYSTEM == "Darwin":
        run(["launchctl", "unload", "-w", PLIST_PATH])
        try:
            os.remove(PLIST_PATH)
        except OSError:
            pass
    else:
        run(["systemctl", "disable", "--now", SERVICE_NAME])
        try:
            os.remove(UNIT_PATH)
        except OSError:
            pass
        run(["systemctl", "daemon-reload"])


def _shortcut_dirs():
    public = os.environ.get("PUBLIC", r"C:\Users\Public")
    progdata = os.environ.get("ProgramData", r"C:\ProgramData")
    return [os.path.join(public, "Desktop"),
            os.path.join(progdata, "Microsoft", "Windows", "Start Menu", "Programs")]


def shortcut_path():
    return os.path.join(_shortcut_dirs()[0], "SafeGate.lnk")


def create_shortcut():
    """Put a real 'SafeGate' app icon on the desktop and in the Start menu (Windows)."""
    if SYSTEM != "Windows":
        return
    target = program_path()
    for d in _shortcut_dirs():
        lnk = os.path.join(d, "SafeGate.lnk")
        q = lambda t: t.replace("'", "''")
        script = ("$s = (New-Object -ComObject WScript.Shell).CreateShortcut('%s'); "
                  "$s.TargetPath = '%s'; $s.Arguments = 'open'; $s.IconLocation = '%s,0'; "
                  "$s.Description = 'SafeGate'; $s.WorkingDirectory = '%s'; $s.Save()"
                  % (q(lnk), q(target), q(target), q(os.path.dirname(target))))
        try:
            _ps(script)
        except Exception as e:
            _log_problem(f"Could not create shortcut in {d}: {e}")


def remove_shortcut():
    if SYSTEM == "Windows":
        for d in _shortcut_dirs():
            for name in ("SafeGate.lnk", "SafeGate Panel.url"):
                try:
                    os.remove(os.path.join(d, name))
                except OSError:
                    pass


def find_app_browser():
    """A Chromium browser that can show the panel as its own app window (no tabs or address bar)."""
    if SYSTEM != "Windows":
        return None
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    la = os.environ.get("LOCALAPPDATA", "")
    j = os.path.join
    for p in (j(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
              j(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
              j(pf, "Google", "Chrome", "Application", "chrome.exe"),
              j(pf86, "Google", "Chrome", "Application", "chrome.exe"),
              la and j(la, "Google", "Chrome", "Application", "chrome.exe"),
              j(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")):
        if p and os.path.exists(p):
            return p
    return None


def open_app_window():
    """Open the SafeGate control panel like an app. Falls back to the normal browser."""
    url = f"http://localhost:{WEB_PORT}/"
    exe = find_app_browser()
    if exe:
        try:
            subprocess.Popen([exe, f"--app={url}", "--window-size=1120,800"], close_fds=True)
            return
        except OSError:
            pass
    webbrowser.open(url)


# --------------------------------------------------------------------------
# "Hard to remove" protection (Windows)
# --------------------------------------------------------------------------
# A person with administrator rights can always remove software from their own
# computer in the end, so this can't be absolutely unbreakable. What it does:
#   * SafeGate's folder becomes read-only for administrators (only the
#     background program itself can change or delete it),
#   * the background task can't be stopped or deleted by administrators,
#   * "Apps & features" lists SafeGate, and its Uninstall button asks for the
#     password.
UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SafeGate"
_SYS, _ADMINS = "*S-1-5-18", "*S-1-5-32-544"


def _unlock_folder():
    if SYSTEM == "Windows":
        run(["takeown", "/f", HOME, "/r", "/d", "y"])      # SYSTEM owns a locked folder; take it back first
        run(["icacls", HOME, "/inheritance:r", "/grant:r",
             f"{_SYS}:(OI)(CI)F", f"{_ADMINS}:(OI)(CI)F"])


def _lock_task():
    # Only SYSTEM may see, change, stop or delete the task.
    return _ps("$s = New-Object -ComObject 'Schedule.Service'; $s.Connect(); "
               "$t = $s.GetFolder('\\').GetTask('SafeGate'); "
               "$t.SetSecurityDescriptor('D:(A;;FA;;;SY)', 0)")


def _unlock_task():
    return _ps("$s = New-Object -ComObject 'Schedule.Service'; $s.Connect(); "
               "$t = $s.GetFolder('\\').GetTask('SafeGate'); "
               "$t.SetSecurityDescriptor('D:(A;;FA;;;SY)(A;;FA;;;BA)', 0)")


def _write_uninstall_entry():
    import winreg
    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0,
                             winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY)
    with key:
        for name, val in (("DisplayName", "SafeGate"), ("DisplayVersion", VERSION),
                          ("Publisher", "SafeGate (free and open source)"),
                          ("UninstallString", f'"{program_path()}" manage'),
                          ("DisplayIcon", program_path())):
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, val)
        for name in ("NoModify", "NoRepair"):
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, 1)


def _remove_uninstall_entry():
    try:
        import winreg
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, winreg.KEY_WOW64_64KEY)
    except (OSError, ImportError):
        pass


def harden(log=print):
    """Turn on 'hard to remove'. Returns True on success; rolls back if the filter stops answering."""
    if SYSTEM != "Windows":
        return False
    try:
        # The background task is locked LAST: once it is locked, an administrator can't undo it,
        # so everything that could fail is checked before that.
        if FROZEN:
            _write_uninstall_entry()
        # The owner of a folder can always rewrite its permissions, so make SYSTEM the owner first.
        run(["icacls", HOME, "/setowner", _SYS, "/t", "/c"])
        run(["icacls", HOME, "/inheritance:r", "/grant:r",
             f"{_SYS}:(OI)(CI)F", f"{_ADMINS}:(OI)(CI)RX"])
        time.sleep(2)
        if not self_test():
            raise RuntimeError("the filter stopped answering after locking the folder")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{WEB_PORT}/api/status", timeout=5) as r:
                r.read()
        except Exception:
            raise RuntimeError("the control panel is not answering (port in use?), so removal would be impossible")
        r = _lock_task()
        if r.returncode:
            raise RuntimeError((r.stderr or "task lock failed").strip()[:200])
        return True
    except Exception as e:
        _log_problem(f"Could not turn on 'hard to remove': {e}")
        _unlock_folder()
        _remove_uninstall_entry()
        log("  Could not turn on 'hard to remove' (SafeGate still works normally).")
        return False


def _delete_folder_later():
    """Delete SafeGate's own folder after this program has exited."""
    if SYSTEM == "Windows":
        try:
            os.remove(CONFIG_PATH)                  # forget the password at once, even if the folder lingers
        except OSError:
            pass
        cmdline = (f'cmd /c ping -n 5 127.0.0.1 >nul & rmdir /s /q "{HOME}" & '
                   f'ping -n 10 127.0.0.1 >nul & rmdir /s /q "{HOME}"')
        base = 0x00000008 | 0x00000200            # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        try:                                         # CREATE_BREAKAWAY_FROM_JOB: survive the task ending
            subprocess.Popen(cmdline, shell=True, creationflags=base | 0x01000000, close_fds=True)
        except OSError:
            subprocess.Popen(cmdline, shell=True, creationflags=base, close_fds=True)
    else:
        shutil.rmtree(HOME, ignore_errors=True)



# --------------------------------------------------------------------------
# Block-list updates
# --------------------------------------------------------------------------
def update_blocklist(url=None, log=print):
    url = url or load_config()["blocklist_url"]
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SafeGate/" + VERSION})
        with urllib.request.urlopen(req, timeout=60) as r:
            text = r.read().decode("utf-8", "ignore")
    except Exception as e:
        log(f"  Could not download the list ({e}). Built-in rules and the "
            "CleanBrowsing filter still protect you.")
        return False
    count = sum(1 for l in text.splitlines() if l.strip() and not l.startswith("#"))
    os.makedirs(HOME, exist_ok=True)
    with open(BLOCKLIST_PATH, "w", encoding="utf-8") as f:
        f.write(text)
    log(f"  Saved ~{count:,} entries.")
    return True


# --------------------------------------------------------------------------
# Install / uninstall (shared by the command line and the GUI app)
# --------------------------------------------------------------------------
def is_installed():
    try:
        return bool(load_config()["password_hash"])
    except OSError:
        return False


def check_environment():
    if SYSTEM == "Windows" and not FROZEN and "windowsapps" in sys.executable.lower():
        die("this Python came from the Microsoft Store, which the background service can't use.\n"
            "Install Python from python.org (tick 'Install for all users' and 'Add to PATH'), then retry.")


def install_everything(password, log=print, skip_blocklist=False, block_images=False, hard_to_remove=False,
                       image_search=False):
    """Full install. Returns True if the filter is answering afterwards."""
    require_admin()
    check_environment()
    cfg = load_config()
    if cfg["password_hash"]:
        die("SafeGate is already set up. Uninstall it first to start over.")
    clear_leftovers()
    log("Securing SafeGate's settings...")
    set_password(cfg, password)
    cfg["block_images"] = bool(block_images)
    cfg["block_image_search"] = bool(image_search)
    secure_home()
    save_config(cfg)
    log("Copying program files...")
    deploy_program()
    if not skip_blocklist:
        log("Downloading the block-list (this can take a minute)...")
        update_blocklist(log=log)
    log("Installing the always-on background service...")
    install_service()
    create_shortcut()
    if block_images or image_search:
        log("Setting up picture protection in your web browsers...")
        sync_image_policy(cfg)
    log("Starting the filter...")
    ok = False
    for _ in range(15):
        if self_test():
            ok = True
            break
        time.sleep(1)
    ok = ok or self_test()
    if ok and hard_to_remove and SYSTEM == "Windows":
        log("Making SafeGate hard to remove without the password...")
        cfg = load_config()
        cfg["tamper_protection"] = True
        save_config(cfg)                 # must be saved first: the folder becomes read-only for admins
        if not harden(log):
            cfg["tamper_protection"] = False
            save_config(cfg)
    return ok


def uninstall_everything(log=print, delayed=False):
    """Restore DNS, remove the service and wipe SafeGate's data. (Caller checks the password.)
    delayed=True is used by the background program itself: it can't delete the
    folder it is running from, so a helper does that once it has exited."""
    require_admin()
    log("Restoring your original internet settings...")
    restore_dns()
    log("Allowing images in your browsers again...")
    remove_image_policy()
    log("Removing the background service...")
    if SYSTEM == "Windows":
        _unlock_task()
        _unlock_folder()
        _remove_uninstall_entry()
    if delayed and SYSTEM == "Windows":
        run(["schtasks", "/Delete", "/TN", "SafeGate", "/F"])     # leaves this running copy alone
        remove_shortcut()
        _delete_folder_later()
        return
    remove_service()
    remove_shortcut()
    time.sleep(1)
    shutil.rmtree(HOME, ignore_errors=True)   # also forgets the password, so you can reinstall


# --------------------------------------------------------------------------
# Web control panel  (http://localhost:8787)
# --------------------------------------------------------------------------
_uninstalling = threading.Event()   # set while SafeGate is removing itself
_sessions = {}                      # token -> expiry time
SESSION_SECONDS = 30 * 60

SITE_URL = "https://joshjohn27.github.io/safegate/"

PANEL_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SafeGate</title>
<style>
:root{--night:#0B1230;--navy:#101A44;--indigo:#1B2A63;--gold:#F2B544;--glow:#F8CC78;
--bg:#F3F4F8;--card:#fff;--ink:#151B3B;--muted:#5B6385;--line:#E2E5EE;--soft:#EEF0F7;
--ok:#12805A;--okbg:#E3F5EC;--warn:#9A5B00;--warnbg:#FDF1D8;--bad:#C0392B;--badbg:#FCE8E5;
--shadow:0 1px 2px #0b12301a,0 8px 24px #0b12300d}
@media(prefers-color-scheme:dark){:root{--bg:#0A0F26;--card:#121A3E;--ink:#EEF1FA;--muted:#A9B3D3;--line:#243063;--soft:#18224F;
--ok:#5ED39A;--okbg:#10382C;--warn:#F2B544;--warnbg:#3A2C0C;--bad:#F08A7B;--badbg:#3E1B1A;--shadow:0 1px 2px #0006}}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,sans-serif;display:flex;min-height:100vh}
svg{display:block}
button{font:inherit;cursor:pointer}
button:focus-visible,input:focus-visible,a:focus-visible,[tabindex]:focus-visible{outline:3px solid var(--gold);outline-offset:2px}
/* sidebar */
.side{width:240px;flex:none;background:linear-gradient(180deg,var(--night),var(--navy));color:#fff;display:flex;flex-direction:column;padding:22px 14px;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:11px;padding:0 8px 22px}
.brand svg{width:36px;height:36px}
.brand b{font-size:19px;letter-spacing:-.01em;display:block;line-height:1.1}
.brand small{color:#AEB9D8;font-size:12px}
.nav{display:grid;gap:4px}
.nav button{display:flex;align-items:center;gap:12px;width:100%;padding:11px 12px;border:0;border-radius:10px;background:none;color:#C5CDE6;text-align:left;font-weight:600;font-size:15px}
.nav button svg{width:20px;height:20px;flex:none}
.nav button:hover{background:#ffffff12;color:#fff}
.nav button[aria-current=page]{background:#ffffff1c;color:#fff;box-shadow:inset 3px 0 0 var(--gold)}
.side .grow{flex:1}
.lockchip{display:flex;align-items:center;gap:10px;margin:0 4px 10px;padding:11px 12px;border-radius:10px;background:#ffffff10;font-size:13px;color:#C5CDE6}
.lockchip button{margin-left:auto;border:0;background:var(--gold);color:#2b1d00;font-weight:700;border-radius:8px;padding:6px 12px;font-size:13px}
.lockchip svg{width:18px;height:18px;flex:none}
.ver{font-size:12px;color:#7F8BB5;padding:0 8px}
/* main */
.main{flex:1;min-width:0;display:flex;flex-direction:column}
.bar{display:flex;align-items:center;gap:14px;padding:20px 32px;border-bottom:1px solid var(--line);background:var(--card)}
.bar h1{font-size:22px;margin:0;letter-spacing:-.015em}
.pill{margin-left:auto;display:inline-flex;align-items:center;gap:8px;padding:6px 14px;border-radius:999px;font-weight:700;font-size:13.5px;background:var(--okbg);color:var(--ok)}
.pill i{width:8px;height:8px;border-radius:50%;background:currentColor;box-shadow:0 0 0 0 currentColor;animation:pulse 2.4s infinite}
.pill.paused{background:var(--warnbg);color:var(--warn)}.pill.disabled,.pill.offline{background:var(--badbg);color:var(--bad)}
@keyframes pulse{0%{box-shadow:0 0 0 0 #12805A66}70%,100%{box-shadow:0 0 0 8px #12805A00}}
@media(prefers-reduced-motion:reduce){.pill i{animation:none}}
.view{padding:28px 32px 48px;max-width:1120px;width:100%}
.view[hidden]{display:none}
.grid{display:grid;gap:18px}
.g4{grid-template-columns:repeat(4,minmax(0,1fr))}.g2{grid-template-columns:repeat(2,minmax(0,1fr))}
.g21{grid-template-columns:minmax(0,1.6fr) minmax(0,1fr)}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:22px;box-shadow:var(--shadow)}
.card h2{font-size:16px;margin:0 0 2px}
.card .sub{color:var(--muted);font-size:14px;margin:0 0 14px}
/* hero */
.hero{display:flex;align-items:center;gap:26px;padding:28px;border:0;color:#fff;background:radial-gradient(120% 140% at 0% 0%,#2A3C85 0%,var(--indigo) 38%,var(--night) 100%);position:relative;overflow:hidden;margin-bottom:18px}
.hero:after{content:"";position:absolute;right:-60px;top:-60px;width:260px;height:260px;border-radius:50%;background:radial-gradient(circle,#F2B54430,#F2B54400 70%)}
.shield{width:92px;height:104px;flex:none}
.hero h2{font-size:28px;margin:0;letter-spacing:-.02em;color:#fff}
.hero p{margin:6px 0 0;color:#C5CDE6;max-width:34em}
.hero .acts{margin-left:auto;display:flex;flex-direction:column;gap:10px;z-index:1}
.hero.paused .shield .ring{stroke:#F2B544}.hero.disabled .shield .ring{stroke:#F08A7B}
/* tiles */
.tile{display:flex;flex-direction:column;gap:4px}
.tile .ico{width:38px;height:38px;border-radius:10px;background:var(--soft);display:grid;place-items:center;color:var(--indigo);margin-bottom:8px}
@media(prefers-color-scheme:dark){.tile .ico{color:var(--glow)}}
.tile .ico svg{width:20px;height:20px}
.tile b{font-size:28px;line-height:1.1;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.tile span{color:var(--muted);font-size:13.5px}
/* buttons */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:11px 18px;border-radius:10px;border:1px solid var(--line);background:var(--card);color:var(--ink);font-weight:650}
.btn:hover{border-color:var(--gold)}
.btn.gold{background:var(--gold);border-color:var(--gold);color:#2b1d00}.btn.gold:hover{background:var(--glow)}
.btn.ghost{background:#ffffff14;border-color:#ffffff33;color:#fff}.btn.ghost:hover{background:#ffffff24;border-color:var(--gold)}
.btn.danger{color:var(--bad);border-color:var(--bad);background:transparent}.btn.danger:hover{background:var(--badbg)}
.btn.sm{padding:7px 12px;font-size:13.5px}
.row{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
/* switch */
.sw{display:flex;align-items:center;gap:16px;justify-content:space-between}
.sw .t b{display:block;font-size:16px}.sw .t span{color:var(--muted);font-size:14px}
.toggle{position:relative;width:52px;height:30px;flex:none;border:0;border-radius:999px;background:#B9BFD3;transition:background .2s}
.toggle:after{content:"";position:absolute;top:3px;left:3px;width:24px;height:24px;border-radius:50%;background:#fff;box-shadow:0 1px 3px #0004;transition:transform .2s}
.toggle[aria-checked=true]{background:var(--ok)}.toggle[aria-checked=true]:after{transform:translateX(22px)}
/* chart */
.chart{display:flex;align-items:flex-end;gap:7px;height:150px;padding-top:8px}
.chart .col{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;height:100%;gap:6px;min-width:0}
.chart .bar2{width:100%;border-radius:6px 6px 2px 2px;background:linear-gradient(180deg,var(--gold),#D9962A);min-height:3px;position:relative}
.chart .bar2.zero{background:var(--line)}
.chart small{font-size:11px;color:var(--muted)}
.chart .n{font-size:11px;font-weight:700;color:var(--muted)}
.empty{color:var(--muted);font-size:14px;padding:6px 0}
/* lists */
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0 16px;min-height:12px}
.chip{display:inline-flex;align-items:center;gap:8px;padding:6px 6px 6px 12px;border-radius:999px;background:var(--soft);font-size:14px}
.chip button{border:0;width:22px;height:22px;border-radius:50%;background:#0b123022;color:inherit;line-height:1;font-size:14px}
.chip button:hover{background:var(--bad);color:#fff}
.add{display:flex;gap:10px}
input[type=text],input[type=password]{flex:1;min-width:0;padding:11px 14px;border:1.5px solid var(--line);border-radius:10px;background:var(--bg);color:var(--ink);font:inherit}
.top-row{display:grid;grid-template-columns:minmax(0,1fr) 70px;gap:12px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line);font-size:14px}
.top-row:last-child{border:0}
.meter{height:6px;border-radius:99px;background:var(--soft);margin-top:5px;overflow:hidden}.meter i{display:block;height:100%;background:var(--gold)}
.top-row .c{text-align:right;font-weight:700;font-variant-numeric:tabular-nums}
/* browsers */
.br{display:flex;align-items:center;gap:12px;padding:12px 0;border-bottom:1px solid var(--line)}
.br:last-child{border:0}.br b{display:block}.br span.n{color:var(--muted);font-size:13.5px}
.badge{margin-left:auto;padding:3px 11px;border-radius:99px;font-size:12.5px;font-weight:700;background:var(--okbg);color:var(--ok);white-space:nowrap}
.badge.bad{background:var(--badbg);color:var(--bad)}
.note{display:flex;gap:12px;padding:14px;border-radius:12px;background:var(--warnbg);color:var(--ink);font-size:14px;margin-top:14px}
.note svg{width:20px;height:20px;flex:none;color:var(--warn)}
.danger-zone{border-color:#C0392B55}
/* modal + toast */
.scrim{position:fixed;inset:0;background:#0B1230b3;display:grid;place-items:center;z-index:20;padding:16px}
.scrim[hidden]{display:none}
.modal{background:var(--card);border-radius:18px;padding:28px;width:min(420px,100%);box-shadow:0 20px 60px #0008}
.modal h2{margin:0 0 4px;font-size:20px}.modal p{margin:0 0 16px;color:var(--muted)}
.modal .err{color:var(--bad);min-height:1.4em;margin:8px 0 0;font-size:14px}
.toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);max-width:92vw;padding:13px 20px;border-radius:12px;background:var(--night);color:#fff;font-weight:600;box-shadow:0 8px 28px #0007;z-index:30}
.toast.bad{background:var(--bad)}.toast[hidden]{display:none}
.kv{display:flex;justify-content:space-between;gap:16px;padding:11px 0;border-bottom:1px solid var(--line);font-size:14.5px}
.kv:last-child{border:0}.kv span:first-child{color:var(--muted)}
[hidden]{display:none!important}
.locked-note{display:flex;align-items:center;justify-content:space-between;gap:12px;color:var(--muted)}
.card.locked-note{margin-bottom:18px}
@media(max-width:1000px){.g4{grid-template-columns:repeat(2,minmax(0,1fr))}.g21{grid-template-columns:minmax(0,1fr)}}
@media(max-width:780px){
  body{flex-direction:column}
  .side{width:100%;height:auto;position:static;flex-direction:row;align-items:center;padding:10px 12px;gap:6px;overflow-x:auto}
  .brand{padding:0 8px 0 0}.brand small,.ver,.side .grow{display:none}
  .nav{display:flex}.nav button{padding:9px 11px;white-space:nowrap}
  .nav button span{display:none}.nav button[aria-current=page] span{display:inline}
  .lockchip{display:none}
  .bar{padding:16px}.view{padding:18px 16px 40px}.g2{grid-template-columns:minmax(0,1fr)}
  .hero{flex-direction:column;align-items:flex-start}.hero .acts{margin-left:0;flex-direction:row;flex-wrap:wrap}
}
</style></head><body>
<aside class="side">
  <div class="brand">
    <svg viewBox="0 0 44 44" aria-hidden="true"><path d="M5 41V21a17 17 0 0 1 34 0v20z" fill="#1B2A63" stroke="#F2B544" stroke-width="2"/><circle cx="22" cy="30" r="6" fill="#F2B544"/><path d="M13 41V22M18 41V22M26 41V22M31 41V22" stroke="#F2B544" stroke-width="1.4" opacity=".6"/></svg>
    <div><b>SafeGate</b><small>Freedom is worth guarding</small></div>
  </div>
  <nav class="nav" id="nav" aria-label="Sections">
    <button data-view="overview" aria-current="page"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="2"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="2"/></svg><span>Overview</span></button>
    <button data-view="pictures"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/><path d="M4 20L20 4"/></svg><span>Pictures</span></button>
    <button data-view="sites"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></svg><span>Websites</span></button>
    <button data-view="activity"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/></svg><span>Activity</span></button>
    <button data-view="settings"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg><span>Settings</span></button>
  </nav>
  <div class="grow"></div>
  <div class="lockchip" id="lockchip"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/></svg><span id="lockTxt">Locked</span><button id="lockBtn">Unlock</button></div>
  <div class="ver" id="ver"></div>
</aside>

<div class="main">
  <div class="bar"><h1 id="title">Overview</h1><span id="pill" class="pill"><i></i><em style="font-style:normal" id="pillTxt">...</em></span></div>

  <!-- OVERVIEW -->
  <section class="view" id="v-overview">
    <div class="card hero" id="hero">
      <svg class="shield" viewBox="0 0 92 104" aria-hidden="true"><path d="M46 4l38 14v30c0 26-16 44-38 52C24 92 8 74 8 48V18z" fill="#ffffff14" stroke="#F2B544" stroke-width="3" class="ring"/><path id="shieldMark" d="M29 52l12 12 23-26" fill="none" stroke="#fff" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/></svg>
      <div><h2 id="heroTitle">Checking...</h2><p id="heroText"></p></div>
      <div class="acts"><button class="btn gold" id="heroMain">Turn on</button><button class="btn ghost" data-pause="60">Pause for 1 hour</button></div>
    </div>
    <div class="grid g4">
      <div class="card tile"><div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6z"/></svg></div><b id="tBlock">-</b><span>adult sites on the blocked list</span></div>
      <div class="card tile"><div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/></svg></div><b id="tWeek">&#8211;</b><span>blocked this week</span></div>
      <div class="card tile"><div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg></div><b id="tAllow">-</b><span>always-OK websites</span></div>
      <div class="card tile"><div class="ico"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M21 16l-5-5-8 8"/></svg></div><b id="tPics">-</b><span>pictures</span></div>
    </div>
    <div class="grid g21" style="margin-top:18px">
      <div class="card"><h2>Blocked attempts</h2><p class="sub">The last 14 days</p><div id="ovChart"></div></div>
      <div class="card"><h2>Quick settings</h2><p class="sub">Changes need your password.</p>
        <div class="sw"><div class="t"><b>Protection</b><span id="swProtSub">&nbsp;</span></div><button class="toggle" role="switch" id="swProt" aria-checked="false" aria-label="Protection"></button></div>
        <hr style="border:0;border-top:1px solid var(--line);margin:16px 0">
        <div class="sw"><div class="t"><b>Hide pictures</b><span>Strict mode</span></div><button class="toggle" role="switch" id="swPics" aria-checked="false" aria-label="Hide pictures"></button></div>
        <hr style="border:0;border-top:1px solid var(--line);margin:16px 0">
        <div class="row"><button class="btn sm" data-pause="15">Pause 15 min</button><button class="btn sm" data-pause="60">Pause 1 hour</button></div>
      </div>
    </div>
  </section>

  <!-- PICTURES -->
  <section class="view" id="v-pictures" hidden>
    <div class="grid g2">
      <div class="card"><h2>Pictures</h2><p class="sub" id="picSub"></p>
        <div class="sw"><div class="t"><b>Block image search</b><span>Google Images, Bing Images and similar. Thumbnails and website icons still show.</span></div><button class="toggle" role="switch" id="swSearch" aria-checked="false" aria-label="Block image search"></button></div>
        <hr style="border:0;border-top:1px solid var(--line);margin:16px 0">
        <div class="sw"><div class="t"><b>Hide every picture (Strict)</b><span>Nothing visual loads anywhere, including thumbnails and icons, except on your always-OK list</span></div><button class="toggle" role="switch" id="swPics2" aria-checked="false" aria-label="Strict mode"></button></div>
        <div class="note" id="picNote"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16.5v.5"/></svg><div>The change reaches a browser only after every window of it is closed and opened again. <b>Save your work first.</b></div></div>
        <div class="row" style="margin-top:14px"><button class="btn" id="closeBr">Close my browsers now</button></div>
      </div>
      <div class="card"><h2>Your browsers</h2><p class="sub">A live check that the setting really took effect.</p><div id="brList"><div class="empty">Switch on Strict mode to see this.</div></div>
        <div class="note" style="margin-top:14px"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16.5v.5"/></svg><div><b>Edge</b> can ignore this if you are signed in to Edge with a Microsoft account. <b>Chrome</b> and <b>Brave</b> work best. Firefox, Opera and Vivaldi can't be controlled.</div></div>
      </div>
    </div>
  </section>

  <!-- WEBSITES -->
  <section class="view" id="v-sites" hidden>
    <div id="sitesLocked" class="card locked-note" hidden><span>Enter your password to see and change these lists.</span><button class="btn gold sm" data-unlock>Unlock</button></div>
    <div class="grid g2" id="sitesBody">
      <div class="card"><h2>Always OK</h2><p class="sub">Trusted websites such as a Bible site or your bank. Never blocked, and their pictures still show.</p>
        <div class="chips" id="allowList"></div><form class="add" data-add="allow"><input type="text" placeholder="example.com" aria-label="Website to always allow" required><button class="btn gold">Add</button></form></div>
      <div class="card"><h2>Always blocked</h2><p class="sub">Anything you add here is blocked, on top of the built-in list.</p>
        <div class="chips" id="blockList"></div><form class="add" data-add="block"><input type="text" placeholder="example.com" aria-label="Website to block" required><button class="btn gold">Block</button></form></div>
    </div>
  </section>

  <!-- ACTIVITY -->
  <section class="view" id="v-activity" hidden>
    <div id="actLocked" class="card locked-note" hidden><span>Enter your password to see what was blocked.</span><button class="btn gold sm" data-unlock>Unlock</button></div>
    <div class="grid g21" id="actBody">
      <div class="card"><h2>Blocked attempts</h2><p class="sub">Per day, last 14 days. Total this week: <b id="actTotal">0</b></p><div id="actChart"></div></div>
      <div class="card"><h2>Most blocked</h2><p class="sub">Last 7 days</p><div id="actTop"></div>
        <div class="row" style="margin-top:14px"><button class="btn sm" id="updBtn">Refresh the blocked list</button></div>
        <p class="sub" style="margin:10px 0 0">The list also refreshes by itself about once a week.</p></div>
    </div>
  </section>

  <!-- SETTINGS -->
  <section class="view" id="v-settings" hidden>
    <div class="grid g2">
      <div class="card"><h2>Password</h2><p class="sub">Best kept by a person you trust.</p>
        <form id="pwForm" style="display:grid;gap:10px"><input type="password" id="curPw" placeholder="Current password" autocomplete="current-password" required><input type="password" id="newPw" placeholder="New password (8 or more characters)" autocomplete="new-password" required><div><button class="btn gold">Change password</button></div></form></div>
      <div class="card"><h2>About this computer</h2><p class="sub">&nbsp;</p>
        <div class="kv"><span>Version</span><span id="kVer">-</span></div>
        <div class="kv"><span>Hard to remove</span><span id="kHard">-</span></div>
        <div class="kv"><span>Strict mode</span><span id="kPics">-</span></div>
        <div class="kv"><span>Blocked list</span><span id="kList">-</span></div>
        <div class="row" style="margin-top:16px"><a class="btn" href="__SITE_URL__#feedback" target="_blank" rel="noopener">Share feedback</a></div></div>
      <div class="card danger-zone"><h2>Remove SafeGate</h2><p class="sub">Puts your computer back the way it was. Asks for your password.</p><button class="btn danger" id="rmBtn">Remove SafeGate...</button></div>
    </div>
  </section>
</div>

<div class="scrim" id="scrim" hidden><form class="modal" id="loginForm" role="dialog" aria-modal="true" aria-labelledby="lgT">
  <h2 id="lgT">Enter your password</h2><p>Looking around is free. Changing anything needs the SafeGate password.</p>
  <input type="password" id="pw" placeholder="SafeGate password" autocomplete="current-password" required>
  <div class="err" id="loginErr"></div>
  <div class="row" style="margin-top:14px;justify-content:flex-end"><button type="button" class="btn" id="lgCancel">Cancel</button><button class="btn gold">Unlock</button></div>
</form></div>
<div class="scrim" id="cscrim" hidden><div class="modal" role="dialog" aria-modal="true" aria-labelledby="cfT">
  <h2 id="cfT">Are you sure?</h2><p id="cfText"></p>
  <div class="row" style="justify-content:flex-end"><button class="btn" id="cfNo">Cancel</button><button class="btn danger" id="cfYes">Yes</button></div>
</div></div>
<div id="toast" class="toast" hidden></div>

<script>
var token=null,toastTimer=null,S=null,pending=null;
function esc(t){return String(t).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
function $(id){return document.getElementById(id);}
function say(t,bad){var e=$("toast");e.textContent=t;e.className="toast"+(bad?" bad":"");e.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(function(){e.hidden=true;},5000);}
async function api(method,path,body){
  var o={method:method,headers:{"Content-Type":"application/json"}};
  if(token)o.headers["X-SafeGate-Token"]=token;
  if(body)o.body=JSON.stringify(body);
  var r=await fetch(path,o),d=await r.json().catch(function(){return {};});
  if(r.status===401&&token){lock(true);}
  if(!r.ok)throw new Error(d.error||"Something went wrong. Please try again.");
  return d;
}
/* ---- views ---- */
var TITLES={overview:"Overview",pictures:"Pictures",sites:"Websites",activity:"Activity",settings:"Settings"};
function show(v){
  Object.keys(TITLES).forEach(function(k){$("v-"+k).hidden=(k!==v);});
  document.querySelectorAll("#nav button").forEach(function(b){if(b.dataset.view===v)b.setAttribute("aria-current","page");else b.removeAttribute("aria-current");});
  $("title").textContent=TITLES[v];
  try{location.hash=v;}catch(e){}
  if(token&&(v==="sites"||v==="activity"||v==="overview"))loadAdmin();
  render();
}
/* ---- auth ---- */
function needAuth(fn){ if(token){fn();return;} pending=fn; $("scrim").hidden=false; $("pw").value=""; $("loginErr").textContent=""; $("pw").focus(); }
function unlock(t){token=t;try{sessionStorage.setItem("sgt",t);}catch(e){} $("scrim").hidden=true;
  $("lockTxt").textContent="Unlocked";$("lockBtn").textContent="Lock";loadAdmin();render();
  var f=pending;pending=null;if(f)f();}
function lock(expired){token=null;try{sessionStorage.removeItem("sgt");}catch(e){}
  $("lockTxt").textContent="Locked";$("lockBtn").textContent="Unlock";render();if(expired)say("Locked again. Enter your password to continue.",true);}
$("lockBtn").onclick=function(){token?lock():needAuth(function(){});};
$("lgCancel").onclick=function(){$("scrim").hidden=true;pending=null;};
$("loginForm").addEventListener("submit",async function(e){
  e.preventDefault();$("loginErr").textContent="";
  try{var r=await api("POST","/api/login",{password:$("pw").value});unlock(r.token);}
  catch(err){$("loginErr").textContent=err.message;}
  $("pw").value="";
});
function confirmBox(title,text,yes,fn){$("cfT").textContent=title;$("cfText").textContent=text;$("cfYes").textContent=yes;
  $("cscrim").hidden=false;$("cfYes").onclick=function(){$("cscrim").hidden=true;fn();};$("cfNo").onclick=function(){$("cscrim").hidden=true;};}
/* ---- data ---- */
var R=null; /* report */
async function refreshStatus(){
  try{S=await api("GET","/api/status");}catch(e){S=null;}
  render();
}
async function loadAdmin(){
  try{
    var l=await api("GET","/api/lists");
    $("allowList").innerHTML=chips(l.allow,"unallow");$("blockList").innerHTML=chips(l.block,"unblock");
    R=await api("GET","/api/report?days=14");
    render();
  }catch(e){}
}
function chips(items,kind){
  if(!items.length)return '<span class="empty">Nothing added yet</span>';
  return items.map(function(d){return '<span class="chip">'+esc(d)+'<button aria-label="Remove '+esc(d)+'" data-rm="'+kind+'" data-d="'+esc(d)+'">&times;</button></span>';}).join("");
}
function chart(days){
  var max=Math.max.apply(null,days.map(function(d){return d.count;}).concat([1]));
  return '<div class="chart">'+days.map(function(d){
    var h=d.count?Math.max(6,Math.round(d.count/max*100)):0, dt=new Date(d.date+"T12:00:00");
    return '<div class="col" title="'+esc(d.date)+': '+d.count+'"><span class="n">'+(d.count||"")+'</span><div class="bar2'+(d.count?"":" zero")+'" style="height:'+(h?h+"%":"3px")+'"></div><small>'+dt.getDate()+'</small></div>';
  }).join("")+'</div>';
}
function render(){
  var s=S, st=s?s.state:"offline";
  $("pill").className="pill "+st;
  $("pillTxt").textContent=!s?"Not responding":st==="active"?"Protected":st==="paused"?"Paused":"Turned off";
  $("hero").className="card hero "+st;
  $("heroTitle").textContent=!s?"SafeGate is not responding":st==="active"?"You are protected":st==="paused"?"Protection is paused":"Protection is turned off";
  $("heroText").textContent=!s?"Restart your computer. If this stays, reinstall SafeGate."
    :st==="active"?"Adult websites are blocked on this computer, in every browser and app."
    :st==="paused"?"It switches back on by itself in about "+s.minutes_left+" minutes."
    :"Adult websites are NOT blocked right now. Press Turn on.";
  $("shieldMark").setAttribute("d",st==="active"?"M29 52l12 12 23-26":"M46 30v28M46 70v2");
  $("heroMain").textContent=st==="active"?"Protection is on":"Turn on";
  $("heroMain").disabled=(st==="active");$("heroMain").style.opacity=(st==="active")?".55":"1";
  if(!s)return;
  $("ver").textContent="Version "+s.version;$("kVer").textContent=s.version;
  $("tBlock").textContent=s.blocklist_size.toLocaleString();$("tAllow").textContent=s.allow_count;
  $("tPics").textContent=!s.images_supported?"n/a":s.images?"All hidden":s.image_search?"Search blocked":"Shown";
  $("tWeek").textContent=R?R.total:"\u2013";
  $("kHard").textContent=s.hard_to_remove?"On":"Off";$("kPics").textContent=s.images?"On":"Off";$("kList").textContent=s.blocklist_size.toLocaleString()+" sites";
  var on=(st==="active");
  $("swProt").setAttribute("aria-checked",on);$("swProtSub").textContent=on?"On":st==="paused"?"Paused":"Off";
  [$("swPics"),$("swPics2")].forEach(function(t){t.setAttribute("aria-checked",!!s.images);t.disabled=!s.images_supported;});
  $("swSearch").setAttribute("aria-checked",!!s.image_search);$("swSearch").disabled=!s.images_supported;
  $("picSub").textContent=!s.images_supported?"Picture protection isn't available on this computer.":s.images?"Every picture is hidden (Strict).":s.image_search?"Image search is blocked. Other pictures show normally.":"Pictures show normally.";
  var h="";(s.image_check||[]).forEach(function(c){h+='<div class="br"><div><b>'+esc(c.browser)+'</b><span class="n">'+esc(c.note)+'</span></div><span class="badge'+(c.ok?"":" bad")+'">'+(c.ok?"Working":"Needs attention")+'</span></div>';});
  $("brList").innerHTML=h||'<div class="empty">Turn on a picture setting to see this.</div>';
  var locked=!token;
  $("sitesLocked").hidden=!locked;$("sitesBody").hidden=locked;
  $("actLocked").hidden=!locked;$("actBody").hidden=locked;
  if(R){
    $("ovChart").innerHTML=chart(R.days);$("actChart").innerHTML=chart(R.days);
    var wk=R.days.slice(-7).reduce(function(a,d){return a+d.count;},0);$("actTotal").textContent=wk;$("tWeek").textContent=wk;
    var mx=R.top.length?R.top[0][1]:1;
    $("actTop").innerHTML=R.top.length?R.top.map(function(x){return '<div class="top-row"><div>'+esc(x[0])+'<div class="meter"><i style="width:'+Math.round(x[1]/mx*100)+'%"></i></div></div><div class="c">'+x[1]+'</div></div>';}).join(""):'<div class="empty">Nothing was blocked. Well done.</div>';
  }else{
    $("ovChart").innerHTML='<div class="locked-note"><span>Unlock to see your activity.</span><button class="btn sm" data-unlock>Unlock</button></div>';
  }
}
async function act(path,body){
  try{var r=await api("POST",path,body);say(r.message,false);await refreshStatus();await loadAdmin();return true;}
  catch(e){say(e.message,false||true);return false;}
}
function pause(m){needAuth(function(){act("/api/pause",{minutes:m});});}
document.addEventListener("click",function(e){
  var b=e.target.closest("button,a");if(!b)return;
  if(b.dataset.view)show(b.dataset.view);
  if(b.dataset.unlock!==undefined)needAuth(function(){});
  if(b.dataset.pause!==undefined)pause(parseInt(b.dataset.pause,10));
  if(b.dataset.rm){var k=b.dataset.rm,d=b.dataset.d;needAuth(function(){act("/api/"+k,{domain:d});});}
  if(b.id==="heroMain"&&!b.disabled)needAuth(function(){act("/api/enable",{});});
  if(b.id==="swProt"){var on=b.getAttribute("aria-checked")==="true";
    needAuth(function(){on?confirmBox("Turn protection off?","Adult websites will not be blocked until you turn it back on.","Turn off",function(){act("/api/pause",{minutes:0});}):act("/api/enable",{});});}
  if(b.id==="swSearch"){var ws=b.getAttribute("aria-checked")!=="true";needAuth(function(){act("/api/imagesearch",{enabled:ws});});}
  if(b.id==="swPics"||b.id==="swPics2"){var want=b.getAttribute("aria-checked")!=="true";needAuth(function(){act("/api/images",{enabled:want});});}
  if(b.id==="closeBr")needAuth(function(){confirmBox("Close your browsers?","This closes Chrome, Edge and Brave right now. Unsaved work in them will be lost.","Close them",function(){act("/api/closebrowsers",{});});});
  if(b.id==="updBtn")needAuth(function(){act("/api/updatelists",{});});
  if(b.id==="rmBtn")needAuth(function(){confirmBox("Remove SafeGate?","Adult websites will no longer be blocked on this computer.","Remove it",function(){
    api("POST","/api/uninstall",{}).then(function(){document.body.innerHTML='<main style="margin:auto;padding:40px;text-align:center;max-width:420px"><h2>SafeGate is being removed</h2><p>This takes a few seconds. You can close this window.</p></main>';}).catch(function(er){say(er.message,true);});});});
});
document.querySelectorAll("form[data-add]").forEach(function(f){
  f.addEventListener("submit",function(e){e.preventDefault();var i=f.querySelector("input"),k=f.dataset.add;
    needAuth(async function(){if(await act("/api/"+k,{domain:i.value}))i.value="";});});
});
$("pwForm").addEventListener("submit",function(e){e.preventDefault();
  needAuth(async function(){if(await act("/api/password",{current:$("curPw").value,new:$("newPw").value})){$("curPw").value="";$("newPw").value="";}});});
document.addEventListener("keydown",function(e){if(e.key==="Escape"){$("scrim").hidden=true;$("cscrim").hidden=true;pending=null;}});
try{var sv=sessionStorage.getItem("sgt");if(sv){token=sv;$("lockTxt").textContent="Unlocked";$("lockBtn").textContent="Unlock".replace("Unlock","Lock");loadAdmin();}}catch(e){}
var h0=(location.hash||"").slice(1);show(TITLES[h0]?h0:"overview");
refreshStatus();setInterval(refreshStatus,8000);
</script></body></html>
"""


def read_report_top(days, limit=15):
    total, per_day, per_domain = read_report(days)
    today = datetime.now().date()
    series = []
    for i in range(days - 1, -1, -1):
        d = today - timedelta(days=i)
        series.append({"date": d.isoformat(), "count": per_day.get(d.isoformat(), 0)})
    return {"total": total, "top": per_domain.most_common(limit), "days": series[-14:]}


def panel_status():
    cfg = CONFIG.get()
    now = time.time()
    if not cfg["enabled"]:
        state, mins = "disabled", 0
    elif cfg["paused_until"] > now:
        state, mins = "paused", int((cfg["paused_until"] - now) / 60) + 1
    else:
        state, mins = "active", 0
    return {"version": VERSION, "state": state, "minutes_left": mins,
            "blocklist_size": FILTER.size() + len(BUILTIN_BLOCK),
            "allow_count": len(cfg["allow"]), "block_count": len(cfg["block"]),
            "images": bool(cfg.get("block_images")), "images_supported": images_supported(),
            "image_search": bool(cfg.get("block_image_search")),
            "image_check": image_check(cfg),
            "hard_to_remove": bool(cfg.get("tamper_protection"))}


class PanelHandler(http.server.BaseHTTPRequestHandler):
    server_version = "SafeGate"

    def log_message(self, *args):          # keep the console quiet
        pass

    # -- safety checks ------------------------------------------------------
    def _origin_ok(self):
        """Only accept requests addressed to localhost (blocks DNS-rebinding
        and cross-site requests from other web pages)."""
        good_hosts = (f"127.0.0.1:{WEB_PORT}", f"localhost:{WEB_PORT}")
        if (self.headers.get("Host") or "").lower() not in good_hosts:
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin.lower() in tuple("http://" + h for h in good_hosts)

    def _authed(self):
        tok = self.headers.get("X-SafeGate-Token", "")
        exp = _sessions.get(tok)
        if exp and exp > time.time():
            return True
        _sessions.pop(tok, None)
        return False

    def _send(self, code, payload, ctype="application/json; charset=utf-8"):
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload)
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    # -- GET ----------------------------------------------------------------
    def do_GET(self):
        if not self._origin_ok():
            return self._send(403, {"error": "Forbidden."})
        url = urllib.parse.urlparse(self.path)
        if url.path == "/":
            return self._send(200, PANEL_HTML.replace("__SITE_URL__", SITE_URL), "text/html; charset=utf-8")
        if url.path == "/api/status":
            return self._send(200, panel_status())
        if url.path in ("/api/lists", "/api/report"):
            if not self._authed():
                return self._send(401, {"error": "Please unlock the panel."})
            if url.path == "/api/lists":
                cfg = CONFIG.get()
                return self._send(200, {"allow": sorted(cfg["allow"]), "block": sorted(cfg["block"])})
            try:
                days = int(urllib.parse.parse_qs(url.query).get("days", ["7"])[0])
            except ValueError:
                days = 7
            return self._send(200, read_report_top(max(1, min(days, 365))))
        self._send(404, {"error": "Not found."})

    # -- POST ---------------------------------------------------------------
    def do_POST(self):
        if not self._origin_ok():
            return self._send(403, {"error": "Forbidden."})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(min(n, 10_000)) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, OSError):
            return self._send(400, {"error": "Bad request."})
        path = urllib.parse.urlparse(self.path).path
        with _cfg_lock:
            cfg = load_config()
            if path == "/api/login":
                if not cfg["password_hash"]:
                    return self._send(400, {"error": "SafeGate isn't set up yet."})
                ok, err = verify_password(cfg, str(body.get("password", "")))
                if not ok:
                    return self._send(401, {"error": err})
                token = secrets.token_urlsafe(24)
                _sessions[token] = time.time() + SESSION_SECONDS
                return self._send(200, {"token": token})
            if not self._authed():
                return self._send(401, {"error": "Please unlock the panel."})
            if path == "/api/uninstall":
                self._send(200, {"ok": True, "message": "SafeGate is being removed."})
                def _go():
                    _uninstalling.set()          # stop the watchdog from undoing the removal
                    time.sleep(1)
                    try:
                        uninstall_everything(log=lambda m: None, delayed=True)
                    except Exception as e:       # half-removed: stay running so it can be tried again
                        _log_problem(f"Removal failed: {e}")
                        _uninstalling.clear()
                        return
                    os._exit(0)
                threading.Thread(target=_go, daemon=True).start()
                return
            try:
                message = self._act(path, body, cfg)
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            CONFIG._checked = 0          # make the filter + panel see the change at once
        self._send(200, {"ok": True, "message": message})

    def _act(self, path, body, cfg):
        if path == "/api/pause":
            try:
                minutes = int(body.get("minutes", 0))
            except (TypeError, ValueError):
                raise ValueError("Minutes must be a number.")
            if not 0 <= minutes <= 1440:
                raise ValueError("Pause between 1 and 1440 minutes, or 0 to turn off.")
            if minutes:
                cfg["enabled"], cfg["paused_until"] = True, time.time() + minutes * 60
                message = f"Protection paused for {minutes} minute(s)."
            else:
                cfg["enabled"] = False
                message = "Protection turned off."
        elif path == "/api/enable":
            cfg["enabled"], cfg["paused_until"] = True, 0
            message = "Protection is on."
        elif path in ("/api/allow", "/api/unallow", "/api/block", "/api/unblock"):
            name = path.rsplit("/", 1)[-1]
            key = "allow" if name.endswith("allow") else "block"
            add = not name.startswith("un")
            domain = parse_domain(str(body.get("domain", "")))
            if add and domain not in cfg[key]:
                cfg[key].append(domain)
            elif not add and domain in cfg[key]:
                cfg[key].remove(domain)
            message = f"{'Added' if add else 'Removed'} {domain}."
        elif path == "/api/images":
            if not images_supported():
                raise ValueError("Image blocking isn't available on this operating system yet.")
            cfg["block_images"] = bool(body.get("enabled"))
            message = ("All images are now blocked. Restart your browser to see the change."
                       if cfg["block_images"] else
                       "Images are allowed again. Restart your browser to see the change.")
        elif path == "/api/imagesearch":
            if not images_supported():
                raise ValueError("This isn't available on this computer.")
            cfg["block_image_search"] = bool(body.get("enabled"))
            message = ("Image search (Google Images and similar) is now blocked. Close and reopen your browser."
                       if cfg["block_image_search"] else "Image search is allowed again.")
        elif path == "/api/closebrowsers":
            close_browsers()
            return "Your browsers were closed. Open them again to see the change."
        elif path == "/api/updatelists":
            ok = update_blocklist(log=lambda m: None)
            cfg["last_list_update"] = time.time()
            CONFIG._checked = 0
            message = "Blocked-site list updated." if ok else "Could not reach the internet. Your protection still works."
        elif path == "/api/password":
            ok, err = verify_password(cfg, str(body.get("current", "")))
            if not ok:
                raise ValueError(err)
            new = str(body.get("new", ""))
            if len(new) < 8:
                raise ValueError("New password must be at least 8 characters.")
            set_password(cfg, new)
            message = "Password changed."
        else:
            raise ValueError("Unknown action.")
        save_config(cfg)
        sync_image_policy(cfg)
        return message


def start_panel():
    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", WEB_PORT), PanelHandler)
    except OSError as e:
        print(f"SafeGate: control panel unavailable on port {WEB_PORT} ({e})", file=sys.stderr)
        return None
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
def cmd_run(args):
    """The long-running filter (started by the OS service)."""
    os.makedirs(HOME, exist_ok=True)
    servers = start_servers()
    panel = start_panel()
    if panel:
        servers.append(panel)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except (ValueError, OSError):
            pass
    print(f"SafeGate {VERSION} filtering on 127.0.0.1:{PORT}; "
          f"panel at http://localhost:{WEB_PORT}", flush=True)
    last_dns = last_img = 0.0
    last_list = time.time() - 3500      # first check shortly after start
    while not stop.is_set():
        now = time.time()
        if _uninstalling.is_set():
            stop.wait(1)
            continue
        if not args.no_dns and now - last_dns >= 60:
            last_dns = now
            try:
                apply_dns()                 # watchdog: undo manual DNS changes
            except Exception as e:
                print(f"watchdog error: {e}", file=sys.stderr)
        if not args.no_dns and now - last_img >= 15:
            last_img = now
            sync_image_policy()             # watchdog: keep the image policy in place
        if not args.no_dns and now - last_list >= 3600:
            last_list = now
            try:
                with _cfg_lock:
                    c = load_config()
                    if now - c.get("last_list_update", 0) > 7 * 86400 and update_blocklist(log=lambda m: None):
                        c["last_list_update"] = now
                        save_config(c)
                        CONFIG._checked = 0
            except Exception as e:
                _log_problem(f"list update: {e}")
        stop.wait(2)
    for s in servers:
        s.shutdown()


def cmd_setup(args):
    require_admin()
    check_environment()
    if load_config()["password_hash"]:
        die("SafeGate is already set up. Uninstall it first to start over.")
    print("SafeGate setup\n"
          "Tip: choose a password you do NOT know well - ideally one an accountability\n"
          "partner or parent sets and keeps.\n")
    pw = prompt_new_password()
    strict = True
    if images_supported():
        ans = input("\nAlso hide ALL pictures on every website (Strict mode)? [Y/n] ").strip().lower()
        strict = ans in ("", "y", "yes")
    ok = install_everything(pw, skip_blocklist=args.skip_blocklist, block_images=strict)
    if strict:
        print("\nClose and reopen your web browser (all windows) so the picture setting takes effect.")
    print("\nSafeGate is", "ACTIVE." if ok else
          "installed but not responding yet - run 'status' in a moment.")
    print(f"\nControl panel:  http://localhost:{WEB_PORT}"
          + ("   (shortcut added to your desktop)" if SYSTEM == "Windows" else ""))


def cmd_status(args):
    print(f"SafeGate {VERSION}")
    try:
        cfg = load_config()
    except PermissionError:
        cfg = None
        print("  (run as administrator for full details)")
    print("  Filter responding :", "yes" if self_test() else "NO")
    print(f"  Control panel     : http://localhost:{WEB_PORT}")
    if cfg:
        if not cfg["enabled"]:
            state = "DISABLED (until you run 'enable')"
        elif cfg["paused_until"] > time.time():
            mins = int((cfg["paused_until"] - time.time()) / 60) + 1
            state = f"PAUSED (~{mins} min left)"
        else:
            state = "ACTIVE"
        print("  Protection        :", state)
        print("  Block-list entries:", f"{FILTER.size() + len(BUILTIN_BLOCK):,}")
        print("  Allow-listed sites:", len(cfg["allow"]))
        print("  Custom blocks     :", len(cfg["block"]))


def cmd_disable(args):
    cfg = require_password()
    if args.minutes:
        cfg["paused_until"] = time.time() + args.minutes * 60
        print(f"Protection paused for {args.minutes} minute(s).")
    else:
        cfg["enabled"] = False
        print("Protection disabled. Run 'enable' to turn it back on.")
    save_config(cfg)


def cmd_enable(args):
    require_admin()
    cfg = load_config()
    cfg["enabled"], cfg["paused_until"] = True, 0
    save_config(cfg)
    print("Protection is ON.")


def _edit_list(key, domain, add, password):
    cfg = require_password() if password else (require_admin() or load_config())
    d = norm_domain(domain)
    lst = cfg[key]
    if add and d not in lst:
        lst.append(d)
    if not add and d in lst:
        lst.remove(d)
    save_config(cfg)
    print(f"{'Added' if add else 'Removed'} {d} ({key}-list).")


def cmd_allow(a):   _edit_list("allow", a.domain, True, True)
def cmd_unallow(a): _edit_list("allow", a.domain, False, True)
def cmd_block(a):   _edit_list("block", a.domain, True, False)
def cmd_unblock(a): _edit_list("block", a.domain, False, True)


def cmd_test(args):
    d = norm_domain(args.domain)
    reason = FILTER.check(d)
    print(f"{d}: " + (f"BLOCKED ({reason})" if reason and reason != "canary"
                      else "allowed by SafeGate's own rules "
                           "(CleanBrowsing may still block it)"))


def read_report(days):
    """Return (total, per_day Counter, per_domain Counter) for the last N days."""
    cutoff = datetime.now() - timedelta(days=days)
    per_domain, per_day = collections.Counter(), collections.Counter()
    try:
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    ts, name, _reason = line.rstrip("\n").split("\t")
                    when = datetime.fromisoformat(ts)
                except ValueError:
                    continue
                if when >= cutoff:
                    per_domain[name] += 1
                    per_day[when.date().isoformat()] += 1
    except FileNotFoundError:
        pass
    return sum(per_domain.values()), per_day, per_domain


def cmd_report(args):
    require_admin()
    total, per_day, per_domain = read_report(args.days)
    print(f"Blocked attempts in the last {args.days} day(s): {total}")
    if total:
        print("\nBy day:")
        for day in sorted(per_day):
            print(f"  {day}  {per_day[day]}")
        print("\nTop blocked sites:")
        for name, n in per_domain.most_common(25):
            print(f"  {n:>4}  {name}")


def cmd_images(args):
    if args.mode == "status":
        cfg = load_config()
        covered, other = detect_browsers()
        print("Image blocking :", "ON" if cfg["block_images"] else "off")
        print("Covered browsers found:", ", ".join(covered) or "none")
        if other:
            print("NOT covered (these browsers can't be controlled):", ", ".join(other))
        for r in image_check(cfg):
            print(("  OK    " if r["ok"] else "  FIX   ") + r["browser"] + ": " + r["note"])
        return
    if not images_supported():
        die("image blocking isn't available on this operating system yet.")
    if args.mode == "on":
        require_admin()
        cfg = load_config()
        cfg["block_images"] = True
    else:
        cfg = require_password()
        cfg["block_images"] = False
    save_config(cfg)
    sync_image_policy(cfg)
    print("All images are now blocked." if cfg["block_images"] else "Images are allowed again.")
    print("Restart your browser to see the change.")


def cmd_panel(args):
    print("Opening the SafeGate app...")
    open_app_window()


def cmd_update_blocklist(args):
    require_admin()
    print("Downloading block-list...")
    update_blocklist()


def cmd_change_password(args):
    cfg = require_password("Current password: ")
    set_password(cfg, prompt_new_password())
    save_config(cfg)
    print("Password changed.")


def request_uninstall(password):
    """Ask the running SafeGate to remove itself (needed when 'hard to remove' is on,
    because only the background program may delete its own files).  Returns (ok, error)."""
    def post(path, body, token=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{WEB_PORT}{path}", data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "X-SafeGate-Token": token or ""})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())
    try:
        tok = post("/api/login", {"password": password})["token"]
        post("/api/uninstall", {}, tok)
        return True, ""
    except urllib.error.HTTPError as e:
        try:
            return False, json.loads(e.read()).get("error", "That didn't work.")
        except Exception:
            return False, "That didn't work."
    except Exception:
        return False, ("SafeGate's background program isn't answering. Restart the computer and try again.")


def cmd_uninstall(args):
    require_admin()
    if load_config().get("tamper_protection") and SYSTEM == "Windows":
        # the background program checks the password and does the removal
        pw = getpass.getpass("SafeGate password: ")
        ok, err = request_uninstall(pw)
        if not ok:
            die(err)
        print("SafeGate is removing itself. This takes a few seconds.")
        return
    uninstall_everything()
    print("SafeGate has been removed and your original settings restored.")


def build_parser():
    p = argparse.ArgumentParser(prog="safegate", description="SafeGate content filter")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("run", help="run the filter (used by the service)")
    s.add_argument("--no-dns", action="store_true", help="don't touch system DNS or browser settings")
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser("setup", help="first-time install")
    s.add_argument("--skip-blocklist", action="store_true")
    s.set_defaults(fn=cmd_setup)

    sub.add_parser("status").set_defaults(fn=cmd_status)

    s = sub.add_parser("disable", help="pause or disable protection (password)")
    s.add_argument("-m", "--minutes", type=int, help="pause for N minutes")
    s.set_defaults(fn=cmd_disable)

    sub.add_parser("enable").set_defaults(fn=cmd_enable)
    sub.add_parser("panel", help="open the SafeGate app window").set_defaults(fn=cmd_panel)
    sub.add_parser("open", help="open the SafeGate app window").set_defaults(fn=cmd_panel)
    s = sub.add_parser("images", help="block all images in browsers (strict mode)")
    s.add_argument("mode", choices=["on", "off", "status"])
    s.set_defaults(fn=cmd_images)

    for name, fn, help_ in (("allow", cmd_allow, "allow-list a site (password)"),
                            ("unallow", cmd_unallow, "remove from allow-list (password)"),
                            ("block", cmd_block, "block a site"),
                            ("unblock", cmd_unblock, "remove a custom block (password)"),
                            ("test", cmd_test, "check how a site is treated")):
        s = sub.add_parser(name, help=help_)
        s.add_argument("domain")
        s.set_defaults(fn=fn)

    s = sub.add_parser("report", help="show blocked attempts")
    s.add_argument("-d", "--days", type=int, default=7)
    s.set_defaults(fn=cmd_report)

    sub.add_parser("update-blocklist").set_defaults(fn=cmd_update_blocklist)
    sub.add_parser("change-password").set_defaults(fn=cmd_change_password)
    sub.add_parser("uninstall").set_defaults(fn=cmd_uninstall)
    return p


def main():
    if FROZEN and sys.stdout is None:            # windowed .exe has no console: keep messages in a file
        try:
            os.makedirs(HOME, exist_ok=True)
            sys.stdout = sys.stderr = open(os.path.join(HOME, "problems.log"), "a", encoding="utf-8", buffering=1)
        except OSError:
            pass
    args = build_parser().parse_args()
    try:
        args.fn(args)
    except KeyboardInterrupt:
        print()
    except SafeGateError as e:
        print(f"SafeGate: {e}", file=sys.stderr)
        sys.exit(1)
    except PermissionError as e:
        hint = ("SafeGate is locked so only the password can change it. Use the SafeGate control "
                f"panel at http://localhost:{WEB_PORT} instead."
                if load_config().get("tamper_protection") else "Run as administrator/root.")
        print(f"SafeGate: permission denied ({e}). {hint}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
