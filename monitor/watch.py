"""Puts the parts together: approve a state, check against it, and keep checking."""
from __future__ import annotations

import threading
import time
from pathlib import Path

from .compare import compare
from .scan import LEVELS, Policy, scan
from .store import Store, TamperError


class Monitor:
    def __init__(self, root: Path, store: Store, policy: Policy):
        self.root, self.store, self.policy = root.resolve(), store, policy
        if store.folder.resolve().is_relative_to(self.root):
            raise ValueError("Keep the monitor's own records outside the watched folder.")
        self.lock, self.stopping, self.thread = threading.RLock(), threading.Event(), None
        self.changes, self.seconds, self.checked, self.alarm = [], 0.0, "", ""
        self.state = store.load()

    def create(self) -> dict:
        with self.lock:
            files = scan(self.root, self.policy)
            self.state = {k: v for k, v in (self.state or {}).items() if k in ("entries", "last_seal")} | {"root": str(self.root), "created": time.strftime("%Y-%m-%d %H:%M:%S"), "files": files, "reported": {}}
            self.store.write(self.state, "baseline created", files=len(files))
            return self.check()

    def check(self) -> dict:
        """Compares the folder with the approved state. Each change is written to the journal once."""
        with self.lock:
            if not self.state:
                raise ValueError("Create a baseline first.")
            # The saved copy is read again each time, so tampering while the monitor runs is noticed too.
            saved = self.store.load()
            if saved != self.state:
                raise TamperError("The saved baseline is not the one this monitor wrote.")
            began = time.perf_counter()
            now = scan(self.root, self.policy)
            self.changes = compare(self.root, self.state["files"], now, self.policy)
            self.seconds, self.checked = time.perf_counter() - began, time.strftime("%H:%M:%S")
            seen, current = self.state["reported"], {}
            for c in self.changes:
                mark = f"{c['kind']}:{(c['after'] or {}).get('sha256', '')}:{(c['after'] or {}).get('mode', '')}"
                current[c["path"]] = mark
                if seen.get(c["path"]) != mark:
                    self.store.write(self.state, f"file {c['kind']}", path=c["path"], severity=c["severity"], note=c["note"], sha256=(c["after"] or {}).get("sha256", ""))
            for path in set(seen) - set(current):
                self.store.write(self.state, "back to the approved state", path=path)
            if current != seen:
                self.state["reported"] = current
                self.store.save(self.state)
            return self.summary()

    def approve(self, paths: list[str], reason: str) -> dict:
        """Accepts chosen changes. The reason is kept, so an approval can be questioned later."""
        if not reason.strip():
            raise ValueError("Give a reason for approving this change.")
        with self.lock:
            self.check()
            waiting = {c["path"]: c for c in self.changes}
            if not paths or set(paths) - set(waiting):
                raise ValueError("Choose changes that are still waiting.")
            now = scan(self.root, self.policy)
            for path in paths:
                c = waiting[path]
                if (now.get(path) or {}).get("sha256") != (c["after"] or {}).get("sha256"):
                    raise ValueError(f"{path} changed again after you looked at it. Check it once more.")
                for old in {path, c.get("from_path", path)}:
                    self.state["files"].pop(old, None)
                if path in now:
                    self.state["files"][path] = now[path]
                self.state["reported"].pop(path, None)
                self.store.write(self.state, "change approved", path=path, kind=c["kind"], reason=reason.strip()[:300])
            self.state["files"] = dict(sorted(self.state["files"].items()))
            self.store.save(self.state)
            return self.check()

    def summary(self) -> dict:
        files = self.state["files"] if self.state else {}
        return {"root": str(self.root), "files": len(files), "bytes": sum(f["size"] for f in files.values()), "created": self.state["created"] if self.state else "", "checked": self.checked, "seconds": round(self.seconds, 4), "changes": self.changes,
                "counts": {s: sum(c["severity"] == s for c in self.changes) for s in LEVELS}, "watching": bool(self.thread and self.thread.is_alive()), "alarm": self.alarm, "journal": self.store.verify(self.state)}

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stopping.clear()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()
        if self.thread:
            self.thread.join(10)

    def run(self):
        while not self.stopping.wait(self.policy.interval):
            try:
                self.check()
                self.alarm = ""
            except (TamperError, OSError, ValueError) as error:
                self.alarm = str(error)
