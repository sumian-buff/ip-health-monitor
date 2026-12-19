"""Real Windows user-mode pipe and file checks. No live service, elevation or network."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
import hashlib
import os
import sys
import time
import uuid

import pytest
import pywintypes
import win32pipe
import win32file

import claude_shield as shield
import discovery
import shield_bridge as bridge


@pytest.mark.parametrize("mode", ["ok", "mismatched", "stale", "stall", "malformed"])
def test_local_pipe_handshake(mode):
    name = r"\\.\pipe\IPHealth-Test-" + uuid.uuid4().hex
    pipe = win32pipe.CreateNamedPipe(name, win32pipe.PIPE_ACCESS_DUPLEX,
            win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | 8, 1, 1024, 512, 500, None)
    received = []
    def serve():
        try:
            try:
                win32pipe.ConnectNamedPipe(pipe, None)
            except pywintypes.error as exc:
                if exc.winerror != 535:
                    raise
            try:
                received.append(win32file.ReadFile(pipe, 512)[1])
                if mode == "stall":
                    time.sleep(1.75)
                    return
                until = received[0].decode("ascii").split("|")[-1]
                response = "broken" if mode == "malformed" else f"1|OPEN|1|1|1||{until}|0"
                win32file.WriteFile(pipe, response.encode("ascii"))
                received.append(win32file.ReadFile(pipe, 1)[1])
            except pywintypes.error as exc:
                if exc.winerror not in (109, 232, 233) or mode != "mismatched":
                    raise
        finally:
            pipe.Close()
    count = []
    def identity():
        count.append(True)
        return os.getpid() + int(mode == "mismatched" or mode == "stale" and len(count) >= 3)
    def send(data):
        return bridge.exchange(data, name=name, server=identity)
    def attempt():
        return bridge.pulse("a" * 64, 7890, 123, 456, time.monotonic() + 20, send=send)
    with ThreadPoolExecutor(max_workers=1) as executor:
        job = executor.submit(serve)
        if mode == "ok":
            reply = attempt()
            assert reply["state"] == "OPEN" and 0 < reply["left"] <= 4 and reply["active"]
        else:
            with pytest.raises(TimeoutError if mode == "stall" else ValueError):
                attempt()
        job.result(timeout=4)
    if mode == "mismatched":
        assert received == []
    elif mode != "stall":
        assert len(received) == 2 and received[1] == b"\x06"


@pytest.mark.parametrize("case", ["cancelled", "corrupt", "relocated", "ok"])
def test_helper_fixed_path_and_digest(tmp_path, monkeypatch, case):
    # Intercept the only elevation API before reaching any helper.
    calls = []
    class FakeProcess:
        def Close(self):
            pass
    def fake(**kwargs):
        calls.append(kwargs)
        if case == "cancelled":
            raise pywintypes.error(1223, "test", "cancelled")
        return {"hProcess": FakeProcess()}
    monkeypatch.setattr(bridge.shell, "ShellExecuteEx", fake)
    monkeypatch.setattr(bridge.win32event, "WaitForSingleObject", lambda *_: 0)
    monkeypatch.setattr(bridge.win32process, "GetExitCodeProcess", lambda *_: 0)
    monkeypatch.setattr(bridge, "registration", lambda: "NONE")
    monkeypatch.setattr(bridge.ld, "GUARD", tmp_path / "absent")
    monkeypatch.setattr(bridge.ld, "LOCAL", tmp_path)
    client = tmp_path / "Programs" / "IPHealthMonitor" / bridge.ld.VERSION / "IPHealthMonitor.exe"
    binary = client.parent / "_internal" / bridge.HELPER
    binary.parent.mkdir(parents=True)
    client.write_bytes(b"fixture")
    binary.write_bytes(b"bad" if case == "corrupt" else b"expected")
    monkeypatch.setattr(bridge.ld, "ASSET", binary.parent)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(client if case != "relocated" else tmp_path / "foreign.exe"))
    monkeypatch.setitem(sys.modules, "shield_build", SimpleNamespace(SHA256=hashlib.sha256(b"expected").hexdigest()))
    rc = bridge.run_helper("enable", 7890, "d" * 64)
    assert rc == {"ok": 0, "corrupt": 20, "relocated": 13, "cancelled": 1223}[case]
    if case in ("corrupt", "relocated"):
        assert calls == []
    else:
        assert len(calls) == 1 and calls[0]["lpVerb"] == "runas" and Path(calls[0]["lpFile"]) == binary
        assert calls[0]["lpParameters"].startswith("--enable S-1-") and calls[0]["lpParameters"].endswith("7890 " + "d" * 64)


def test_tun_mixed_port_defaults_to_http_keeps_socks(monkeypatch):
    monkeypatch.setattr(discovery, "system_hint", lambda: None)
    monkeypatch.setattr(discovery, "listeners", lambda: [dict(port=10808, label="Xray")])
    assert [r["protocol"] for r in discovery.candidates(False)] == ["http", "socks5h"]


def test_rebind_can_check_now_without_bypassing_failure_backoff():
    ev = shield.Evidence()
    ev.accept(dict(kind="OK", http_status=200), 3, 4)
    assert ev.next > 4 and ev.live(4)
    ev.reset()
    assert not ev.live(4) and ev.next == 0
    ev.accept(dict(kind="EXIT_CHANGED"), 5, 6)
    ev.reset()
    assert ev.next > 6 and ev.recover
