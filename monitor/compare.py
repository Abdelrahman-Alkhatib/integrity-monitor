"""Works out what changed between the approved state and now."""
from __future__ import annotations

import difflib
from pathlib import Path

from .scan import LEVELS, Policy, digest


def compare(root: Path, old: dict, new: dict, policy: Policy) -> list[dict]:
    gone, added = {p for p in old if p not in new}, {p for p in new if p not in old}
    changes = []

    def add(kind, path, note, severity=None, **more):
        rule = policy.rule(path)
        changes.append({"kind": kind, "path": path, "severity": severity or rule["severity"], "why": rule.get("why", ""), "note": note, "before": brief(old.get(more.get("from_path", path))), "after": brief(new.get(path)), **more})

    # Same content under another name is a move. Empty files all look alike, so they are left out.
    for path in sorted(added):
        source = next((p for p in sorted(gone) if new[path]["size"] and old[p]["sha256"] == new[path]["sha256"] and old[p]["kind"] == new[path]["kind"]), None)
        if source:
            gone.discard(source)
            worst = min(policy.rule(source)["severity"], policy.rule(path)["severity"], key=LEVELS.index)
            add("moved", path, f"Moved or renamed from {source}.", worst, from_path=source)
        else:
            add("added", path, "This file was not there before.")
    for path in sorted(gone):
        add("removed", path, "This file is gone.")
    for path in sorted(set(old) & set(new)):
        a, b = old[path], new[path]
        if (a["kind"], a["sha256"]) != (b["kind"], b["sha256"]):
            if policy.rule(path).get("grows") and a["kind"] == b["kind"] == "file" and b["size"] > a["size"] and digest(root / path, a["size"]) == a["sha256"]:
                continue
            if b["kind"] == "unreadable":
                add("modified", path, f"The file can no longer be checked: {b['problem']}.", "high")
            elif a["kind"] == b["kind"] == "file" and a["modified"] == b["modified"]:
                add("modified", path, "The content changed but the modified time was put back, which hides a change from anyone who looks at dates only.", "critical", faked=True)
            elif policy.rule(path).get("grows"):
                add("modified", path, "Lines that were already written have changed or were removed.")
            else:
                add("modified", path, "The content changed.")
            if "text" in a and "text" in b:
                changes[-1]["diff"] = list(difflib.unified_diff(a["text"].splitlines(), b["text"].splitlines(), "approved", "now", lineterm="", n=2))[:200]
        elif a["mode"] != b["mode"]:
            add("permissions", path, f"Permissions went from {a['mode']} to {b['mode']}.")
    return sorted(changes, key=lambda c: (LEVELS.index(c["severity"]), c["path"]))


def brief(r: dict | None) -> dict | None:
    return {k: v for k, v in r.items() if k != "text"} if r else None
