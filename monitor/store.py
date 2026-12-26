"""Keeps the approved state and the journal so that nobody can quietly rewrite them.

Both are protected with HMAC-SHA256 and a key. Every journal entry also covers the one before it, and the signed
state remembers how long the journal is, so removing entries from the end is noticed as well.
An attacker who can read the key can forge both. Keep the key on another computer or a removable drive.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path


class TamperError(RuntimeError):
    pass


def plain(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class Store:
    def __init__(self, folder: Path, key_file: Path | None = None):
        self.folder, self.key_file = folder, key_file or folder / "secret.key"
        folder.mkdir(parents=True, exist_ok=True)
        self.state_file, self.journal_file = folder / "baseline.json", folder / "journal.jsonl"
        if self.key_file.exists():
            self.key = bytes.fromhex(self.key_file.read_text(encoding="ascii"))
        elif self.state_file.exists():
            raise TamperError("The key is missing, so the saved baseline cannot be trusted.")
        else:
            self.key = secrets.token_bytes(32)
            with os.fdopen(os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as f:
                f.write(self.key.hex())

    def seal(self, purpose: str, value) -> str:
        return hmac.new(self.key, purpose.encode() + b"\0" + plain(value), hashlib.sha256).hexdigest()

    def replace(self, path: Path, text: str):
        """Written beside the old file and then swapped in, so a crash never leaves half a file."""
        temporary = path.with_suffix(".new")
        with temporary.open("w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)

    def save(self, state: dict):
        self.replace(self.state_file, json.dumps({"state": state, "seal": self.seal("baseline", state)}, ensure_ascii=True))

    def load(self) -> dict | None:
        if not self.state_file.exists():
            return None
        try:
            saved = json.loads(self.state_file.read_text(encoding="utf-8"))
            good = hmac.compare_digest(saved["seal"], self.seal("baseline", saved["state"]))
        except (ValueError, KeyError, TypeError) as error:
            raise TamperError("The baseline file is damaged.") from error
        if not good:
            raise TamperError("The baseline was changed by something other than this program.")
        return saved["state"]

    def entries(self) -> list[dict]:
        if not self.journal_file.exists():
            return []
        out = []
        for n, line in enumerate(self.journal_file.read_text(encoding="utf-8").splitlines(), 1):
            try:
                out.append(json.loads(line))
            except ValueError as error:
                raise TamperError(f"Journal line {n} is damaged.") from error
        return out

    def write(self, state: dict, event: str, **detail) -> dict:
        previous = state.get("last_seal", "")
        entry = {"number": state.get("entries", 0) + 1, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event, "detail": detail, "previous": previous}
        entry["seal"] = self.seal("journal", entry)
        with self.journal_file.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(entry, ensure_ascii=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        state["entries"], state["last_seal"] = entry["number"], entry["seal"]
        self.save(state)
        return entry

    def verify(self, state: dict | None = None) -> dict:
        """Checks every entry and names the first one that does not fit."""
        try:
            state, entries, previous = state or self.load() or {}, self.entries(), ""
        except TamperError as error:
            return {"ok": False, "entries": 0, "problem": str(error)}
        for n, e in enumerate(entries, 1):
            body = {k: v for k, v in e.items() if k != "seal"} if isinstance(e, dict) else {}
            if body.get("number") != n or body.get("previous") != previous or not hmac.compare_digest(str(e.get("seal", "")) if isinstance(e, dict) else "", self.seal("journal", body)):
                return {"ok": False, "entries": len(entries), "problem": f"Entry {n} was changed, moved or removed."}
            previous = e["seal"]
        if len(entries) != state.get("entries", 0) or previous != state.get("last_seal", ""):
            return {"ok": False, "entries": len(entries), "problem": f"{state.get('entries', 0)} entries were written but {len(entries)} are left."}
        return {"ok": True, "entries": len(entries), "problem": ""}
