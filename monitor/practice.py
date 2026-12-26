"""A made-up web server folder, and changes that can be made to it for practice."""
from __future__ import annotations

import os
import random
from pathlib import Path

FILES = {
    "config/server.conf": "listen = 443\nallow_uploads = no\nadmin_from = 10.0.0.0/24\nlog_level = normal\nminimum_tls = 1.2\n",
    "config/users.ini": "[sara]\nrole = editor\n\n[omar]\nrole = viewer\n",
    "www/index.html": "<!doctype html>\n<title>Garden club</title>\n<h1>Welcome to the garden club</h1>\n<p>We meet on Saturday.</p>\n",
    "www/about.html": "<!doctype html>\n<title>About</title>\n<p>Growing together since spring.</p>\n",
    "www/contact.php": "<?php\n// Practice file. It only prints a line.\necho 'Write to the club at the gate.';\n",
    "www/style.css": "body { font-family: sans-serif; color: #234; }\n",
    "logs/access.log": "".join(f"2026-12-2{d} 09:{m:02} 10.0.0.{h} GET /index.html 200\n" for d in range(1, 5) for m, h in ((4, 21), (17, 34), (41, 22))),
    "docs/handbook.txt": "How to look after the server.\nCheck the backups every Monday.\n",
    "docs/old-notes.txt": "Order more seeds.\nPaint the shed.\n",
}


def build(root: Path):
    for name, text in FILES.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(text.encode())
    (root / "bin").mkdir(exist_ok=True)
    for name, seed in (("gardend.exe", 1), ("backup.exe", 2)):
        (root / "bin" / name).write_bytes(b"MZ practice file, not a program\0" + random.Random(seed).randbytes(20_000))


def reset(root: Path):
    """Puts the practice folder back. Only files this module can create are touched."""
    for name in ("www/health.php", "docs/archive/old-notes.txt", "cache/page.tmp"):
        (root / name).unlink(missing_ok=True)
    build(root)


def quietly(root: Path):
    """Changes a program and puts its old modified time back, as an intruder might."""
    path = root / "bin/gardend.exe"
    s, data = path.stat(), bytearray(path.read_bytes())
    data[5000:5016] = b"changed practice"
    path.write_bytes(data)
    os.utime(path, ns=(s.st_atime_ns, s.st_mtime_ns))


def write(name: str, change):
    return lambda root: ((root / name).parent.mkdir(parents=True, exist_ok=True), (root / name).write_bytes(change((root / name).read_bytes() if (root / name).exists() else b"")))


def move(root: Path):
    (root / "docs/archive").mkdir(exist_ok=True)
    os.replace(root / "docs/old-notes.txt", root / "docs/archive/old-notes.txt")


ACTIONS = {
    "setting": ("Loosen a server setting", write("config/server.conf", lambda b: b.replace(b"allow_uploads = no", b"allow_uploads = yes").replace(b"10.0.0.0/24", b"0.0.0.0/0"))),
    "script": ("Drop a script in the website", write("www/health.php", lambda b: b"<?php\n// Practice file that stands in for an unwanted script. It does nothing.\n")),
    "program": ("Change a program and hide the date", quietly),
    "log": ("Remove lines from a log", write("logs/access.log", lambda b: b"".join(x for x in b.splitlines(True) if b"10.0.0.34" not in x))),
    "grow": ("Add a normal log line", write("logs/access.log", lambda b: b + b"2026-12-25 10:02 10.0.0.21 GET /about.html 200\n")),
    "page": ("Edit a page", write("www/index.html", lambda b: b.replace(b"Saturday", b"Sunday"))),
    "move": ("Move a document", move),
    "delete": ("Delete a page", lambda root: (root / "www/about.html").unlink(missing_ok=True)),
}
