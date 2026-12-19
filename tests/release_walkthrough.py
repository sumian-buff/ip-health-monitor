"""Exercise the shipped UI + controller in a temporary, offline Windows profile.

Load business logic from the built PYZ. Use synthetic Windows integrations, CLI,
probe, and service so a run cannot change real startup, call UAC or contact sites.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from frozen_source import activate


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("--build", type=Path, required=True)
    cli.add_argument("--screens", type=Path)
    cli.add_argument("--dark", action="store_true")
    args = cli.parse_args()
    assert __debug__
    os.environ["QT_QPA_PLATFORM"] = "windows" if args.screens else "offscreen"
    build = args.build.resolve(strict=True)
    identity, finder = activate(build)
    assert identity["version"] == "4.1.0"
    code = finder.z.extract("shield_build")
    module = {}
    exec(code, module)
    binary = build / "IPHealthMonitor/_internal/IPHealthShield.exe"
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == module["SHA256"]
    assert ("IPHealthClaudeShield41".encode("utf-16-le") in binary.read_bytes())
    attempted = []
    def deny(event, values):
        if event in ("socket.connect", "socket.getaddrinfo", "socket.sendto", "socket.bind",
                     "winreg.SetValue", "winreg.DeleteValue", "winreg.CreateKey",
                     "subprocess.Popen", "os.startfile", "os.system"):
            attempted.append(event)
            raise RuntimeError("Unexpected integration: " + event)
    sys.addaudithook(deny)
    import pytest
    import test_v4_ui as ui
    from test_v4_core import runner, check
    from test_v41_shield import Backend, Inline
    import claude_shield as cs
    import localdata as ld
    import style
    import ui4
    import gate
    assert ld.ASSET == binary.parent
    assert ld.read_json(ld.ASSET / "config.json")["profile"] == "setup"
    assert ld.VERSION == identity["version"]
    app = ui.app.__wrapped__()
    if args.screens:
        # The offscreen backend has no system fonts on some Windows editions.
        # Use native text rendering without exposing the test dialogs.
        from PySide6.QtGui import QFontDatabase
        assert "Microsoft YaHei UI" in QFontDatabase.families()
    if args.dark:
        style.setup(app, True)
    if args.screens:
        args.screens.mkdir(parents=True, exist_ok=False)

    def capture(widget, name):
        app.processEvents()
        if args.screens:
            assert widget.grab().save(str(args.screens / (name + ".png")))

    with tempfile.TemporaryDirectory(prefix="IPHealth-Checks-") as temp:
        profile = Path(temp) / "示例 甲"
        assert not profile.exists() and profile != ld.HOME
        with pytest.MonkeyPatch.context() as mp, contextlib.contextmanager(ui.page.__wrapped__)(profile, app, mp) as trial:
            w, e, h, out = trial
            assert h.names == "offline" and not h.requests and not e.pin
            mock = Backend()
            probes = []
            def echo(*values):
                probes.append(values[0]["port"])
                return dict(kind="OK", http_status=200, captured=ld.now())
            service = e.shield = cs.Controller(e, backend=mock, checker=echo, pool=Inline())
            candidate = h.candidates()[0]
            candidate.update(protocol="http", url="http://127.0.0.1:10808")
            mp.setattr(h, "candidates", lambda guarded=False: [candidate])
            general = h.general
            mp.setattr(h, "general", lambda *a, **k: dict(general(*a, **k), listener_pid=999, listener_start=1))
            wizard = ui.wizard(w, h)
            capture(wizard, "01-select")
            wizard.go.click()
            assert out[-1][0] == "wizard_check" and not h.requests and not mock.attempts
            p = check(e)
            assert len(h.requests) == 2 and not probes
            wizard.update_state("tested", dict(stamp=p["stamp"], address=ld.masked(p["ip"]),
                                  country=p["country"], asn=64501, deadline=p["deadline"]))
            capture(wizard, "02-confirm")
            wizard.go.click()
            assert wizard.pages.currentIndex() == 2 and not wizard.options.protect.isChecked()
            capture(wizard, "03-options")
            mp.setattr(ui4, "confirmed", lambda *args: True)
            wizard.options.protect.click()
            assert not mock.attempts and not probes
            capture(wizard, "04-opted-in")
            wizard.go.click()
            command, options = out[-1]
            assert command == "wizard_save" and options["shield_action"] == "enable"
            assert not options["reputation"] and not options["terminal"] and "path" not in options
            e.command(command, options)
            wizard.update_state("wizard_saved", {})
            e.stable_at = 0
            e.read_local(full=True)
            assert e.net["tun"] and e.net["system_display"] == "已关闭" and len(mock.attempts) == 1
            def cycle(n=6):
                for i in range(n):
                    service.next_message = 0
                    e.publish_due = 0
                    e.cycle()
                w.render(e.latest)
                w.switch(0)
                return e.latest["enhanced"]["shield"]["state"]
            state = cycle()
            assert state == "OPEN", (state, e.latest["reason"], e.latest["colors"])
            assert probes == [10808] and h.start == [True]
            assert h.ip not in str(mock.attempts) and h.ip not in ui4.diagnostics(e.latest)
            w.show()
            capture(w, "05-protected")
            service.warm_until = 0
            assert cycle() == "IDLE" and not mock.messages[-1][-1]
            assert gate.verdict(e.latest, "claude", True)["code"] == 2
            mock.active = True
            assert cycle() == "OPEN" and probes == [10808, 10808]
            mock.fault = "UNCOVERED"
            assert cycle() == "UNCOVERED" and e.latest["colors"]["tray"] == "RED"
            assert not mock.messages[-1][-1] and gate.verdict(e.latest, "claude", True)["code"] == 2
            capture(w, "06-paused")
            mock.fault = None
            assert cycle() == "OPEN"
            service.configure({"shield_action": "remove", "shield_confirm": True})
            assert cycle() == "OFF" and mock.receipt is None
            assert e.latest["colors"]["guard"] == "NA"
            assert [a[0] for a in mock.attempts] == ["enable", "remove"]
            assert e.pin["country"] == "JP" and e.pin["protocol"] == "http"
        with runner(profile) as (eng, host):
            eng.cycle()
            assert eng.pin and eng.pin["country"] == "JP" and not host.requests
            assert eng.latest["colors"]["route"] == "GRAY"
            assert eng.db(lambda db: db.execute("PRAGMA integrity_check").fetchone()[0]) == "ok"
            assert not eng.db(lambda db: db.execute("PRAGMA foreign_key_check").fetchall())
    assert not attempted and {"window", "ui4", "monitor", "claude_shield", "shield_bridge", "gate"} <= finder.loaded
    print(json.dumps(dict(candidate=identity, embedded=len(finder.loaded), dark=args.dark, helper_pinned=True,
        mode="offline", synthetic_service=True, blocked_calls=attempted, steps=3, tun_only=True, opt_in=True,
        states=["OPEN", "IDLE", "OPEN", "UNCOVERED", "OPEN", "OFF"], reopened="GRAY", database="ok")))


if __name__ == "__main__":
    main()
