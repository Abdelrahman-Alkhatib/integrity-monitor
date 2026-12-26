"""Baseline command line.

  python app.py                              open the interface with a practice folder
  python app.py init FOLDER --store PLACE    approve the present state of a folder
  python app.py check FOLDER --store PLACE   compare the folder with the approved state (exit code 1 when it changed)
  python app.py watch FOLDER --store PLACE   keep checking and print every change
  python app.py verify --store PLACE         check that the baseline and the journal were not altered
  python app.py demo                         write the recorded copy used by the portfolio
"""
from __future__ import annotations

import argparse
import sys
import tempfile
import time
from pathlib import Path

from monitor import practice
from monitor.scan import Policy, PolicyError
from monitor.store import Store, TamperError
from monitor.watch import Monitor
from webapp import ApiError, serve

ROOT = Path(__file__).resolve().parent
PORT = 8106


class Desk:
    """The interface works on a practice folder that it creates itself. Real folders are checked from the command line."""

    def __init__(self, place: Path):
        self.folder = place / "practice-server"
        practice.build(self.folder)
        store = Store(place / "records")
        self.monitor = Monitor(self.folder, store, Policy((ROOT / "policy.toml").read_text(encoding="utf-8")))
        if not self.monitor.state:
            self.monitor.create()

    def guarded(self, work):
        try:
            return work()
        except (ValueError, TamperError) as error:
            raise ApiError(str(error)) from error

    def overview(self, _=None) -> dict:
        with self.monitor.lock:
            return self.monitor.summary() | {"root": "practice-server", "actions": {k: v[0] for k, v in practice.ACTIONS.items()}, "watched": [{"path": p, "size": f["size"], "sha256": f["sha256"], "severity": self.monitor.policy.rule(p)["severity"]} for p, f in self.monitor.state["files"].items()]}

    def journal(self, _=None) -> dict:
        with self.monitor.lock:
            return {"entries": self.guarded(self.monitor.store.entries)[::-1][:500], "check": self.monitor.store.verify(self.monitor.state)}

    def policy(self, _=None) -> dict:
        return {"text": self.monitor.policy.text}

    def act(self, args: dict) -> dict:
        if (name := args.get("name")) not in practice.ACTIONS:
            raise ApiError("That practice change does not exist.")
        with self.monitor.lock:
            practice.ACTIONS[name][1](self.folder)
        return self.check()

    def reset(self, _=None) -> dict:
        with self.monitor.lock:
            practice.reset(self.folder)
        return self.check()

    def check(self, _=None) -> dict:
        self.guarded(self.monitor.check)
        return {"ok": True}

    def approve(self, args: dict) -> dict:
        paths = args.get("paths")
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            raise ApiError("Choose at least one change.")
        self.guarded(lambda: self.monitor.approve(paths, str(args.get("reason", ""))))
        return {"ok": True}

    def watching(self, args: dict) -> dict:
        self.monitor.start() if args.get("on") else self.monitor.stop()
        return {"ok": True}


def show(changes: list[dict]):
    for c in changes:
        print(f"{c['severity']:9}{c['kind']:12}{c['path']}  {c['note']}")


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("command", nargs="?", default="serve", choices=["serve", "init", "check", "watch", "verify", "demo"])
    cli.add_argument("folder", nargs="?", type=Path)
    cli.add_argument("--store", type=Path, help="where the baseline and journal are kept, outside the watched folder")
    cli.add_argument("--key", type=Path, help="key file, best kept on another drive")
    cli.add_argument("--policy", type=Path, default=ROOT / "policy.toml")
    cli.add_argument("--port", type=int, default=PORT)
    cli.add_argument("--no-browser", action="store_true")
    args = cli.parse_args()
    if args.command == "serve":
        desk = Desk(ROOT / "data")
        practice.reset(desk.folder)
        serve(ROOT / "web", {"overview": desk.overview, "journal": desk.journal, "policy": desk.policy}, {"act": desk.act, "reset": desk.reset, "check": desk.check, "approve": desk.approve, "watching": desk.watching}, args.port, "Baseline", not args.no_browser)
        return 0
    if args.command == "demo":
        from demo import write_demo
        with tempfile.TemporaryDirectory() as place:
            desk = Desk(Path(place))
            for name in ("page", "grow"):
                desk.act({"name": name})
            desk.approve({"paths": ["www/index.html"], "reason": "The meeting day changed."})
            for name in ("setting", "script", "program", "log", "move", "delete"):
                desk.act({"name": name})
            write_demo(ROOT, {"overview": desk.overview, "journal": desk.journal, "policy": desk.policy}, [("overview", {}), ("journal", {}), ("policy", {})])
        return 0
    if not args.store:
        cli.error("--store is needed")
    try:
        if args.command != "init" and not (args.store / "baseline.json").exists():
            raise ValueError(f"There is no baseline in {args.store}. Create one with init.")
        store = Store(args.store, args.key)
        if args.command == "verify":
            result = store.verify()
            print(f"Baseline and {result['entries']} journal entries are intact." if result["ok"] else f"TAMPERED: {result['problem']}")
            return 0 if result["ok"] else 1
        if not args.folder:
            cli.error("name the folder to watch")
        monitor = Monitor(args.folder, store, Policy(args.policy.read_text(encoding="utf-8")))
        if args.command == "init":
            print(f"Approved {monitor.create()['files']} files in {args.folder}.")
            return 0
        if monitor.state["root"] != str(monitor.root):
            raise ValueError(f"This baseline is for {monitor.state['root']}.")
        result, shown = monitor.check(), None
        if args.command == "check":
            show(result["changes"])
            print(f"{len(result['changes'])} changes, {result['files']} approved files, {result['seconds']} s")
            return 1 if result["changes"] else 0
        print(f"Watching {result['files']} files. Press Ctrl+C to stop.")
        while True:
            now = {(c["path"], c["kind"], (c["after"] or {}).get("sha256")): c for c in result["changes"]}
            show([c for k, c in now.items() if k not in (shown or {})])
            shown = now
            time.sleep(monitor.policy.interval)
            result = monitor.check()
    except KeyboardInterrupt:
        return 0
    except (TamperError, PolicyError, ValueError, OSError) as error:
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
