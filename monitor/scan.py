"""Reads the watched folder and describes every file in it."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
import tomllib
from pathlib import Path

LEVELS = ["critical", "high", "medium", "low"]


class PolicyError(ValueError):
    pass


class Policy:
    def __init__(self, text: str):
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            raise PolicyError(f"The policy is not valid TOML: {error}") from error
        self.text, self.ignore, self.rules = text, data.get("ignore", []), data.get("rule", [])
        self.interval, self.keep = data.get("interval", 5), data.get("keep_text_below", 0)
        if not self.rules:
            raise PolicyError("The policy needs at least one rule.")
        if not isinstance(self.interval, (int, float)) or self.interval < 0.2:
            raise PolicyError("interval must be 0.2 seconds or more.")
        for n, r in enumerate(self.rules, 1):
            if not isinstance(r.get("match"), list) or r.get("severity") not in LEVELS:
                raise PolicyError(f"Rule {n} needs a match list and a severity of {', '.join(LEVELS)}.")

    def skips(self, path: str) -> bool:
        return any(fnmatch.fnmatchcase(path, p) for p in self.ignore)

    def rule(self, path: str) -> dict:
        return next((r for r in self.rules if any(fnmatch.fnmatchcase(path, p) for p in r["match"])), {"severity": "low", "why": "No rule covers this file."})


def digest(path: Path, limit: int | None = None) -> str:
    """SHA-256 of a file, or of only its first `limit` bytes."""
    h, left = hashlib.sha256(), limit
    with path.open("rb") as f:
        while block := f.read(1 << 20 if left is None else min(1 << 20, left)):
            h.update(block)
            if left is not None and not (left := left - len(block)):
                break
    return h.hexdigest()


def describe(path: Path, keep: int) -> dict:
    """One file. It is read again when it changes during reading, so a hash never mixes two versions."""
    for _ in range(4):
        s = path.lstat()
        if stat.S_ISLNK(s.st_mode):
            return {"kind": "link", "target": os.readlink(path), "size": 0, "modified": s.st_mtime_ns, "mode": "", "sha256": hashlib.sha256(os.readlink(path).encode("utf-8", "surrogateescape")).hexdigest()}
        if not stat.S_ISREG(s.st_mode):
            return {"kind": "special", "size": 0, "modified": 0, "mode": stat.filemode(s.st_mode), "sha256": ""}
        record = {"kind": "file", "size": s.st_size, "modified": s.st_mtime_ns, "mode": stat.filemode(s.st_mode), "sha256": digest(path)}
        if s.st_size <= keep:
            data = path.read_bytes()
            if b"\0" not in data and hashlib.sha256(data).hexdigest() == record["sha256"]:
                try:
                    record["text"] = data.decode("utf-8")
                except UnicodeDecodeError:
                    pass
        again = path.lstat()
        if (again.st_mtime_ns, again.st_size) == (s.st_mtime_ns, s.st_size):
            return record
    return record | {"busy": True}


def scan(root: Path, policy: Policy) -> dict[str, dict]:
    if not root.is_dir():
        raise PolicyError(f"{root} is not a folder.")
    found = {}
    # Links are recorded but never followed, so a link cannot lead the monitor out of the folder.
    for folder, folders, files in os.walk(root, followlinks=False):
        here = Path(folder)
        for name in sorted(files + [d for d in folders if (here / d).is_symlink()]):
            path = (here / name).relative_to(root).as_posix()
            if policy.skips(path):
                continue
            try:
                found[path] = describe(here / name, policy.keep)
            except FileNotFoundError:
                continue
            except OSError as error:
                found[path] = {"kind": "unreadable", "size": 0, "modified": 0, "mode": "", "sha256": "", "problem": error.strerror or "cannot be read"}
    return dict(sorted(found.items()))
