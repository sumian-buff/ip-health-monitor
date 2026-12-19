"""Isolated system-integration cases. All test sockets are local-only."""

import asyncio
import json
import socket
import sqlite3
import threading
import time

import pytest

import contract
import guard
import incidents
import ledger
import limits
import localcheck
import localdata as ld
import repository as repo
import sources
import test_contract as vector


def test_guard_real_shared_read(tmp_path, monkeypatch):
    monkeypatch.setattr(vector, "NOW", time.time_ns() // 100)
    state, gate, dog, cfg = vector.guard_sample()
    files = [
        ("state", state),
        ("network-gate-state", gate),
        ("network-gate-watchdog", dog),
        ("config", cfg),
    ]
    for name, obj in files:
        (tmp_path / (name + ".json")).write_text(json.dumps(obj), encoding="utf-8-sig")
    read = lambda: guard.sample(root=tmp_path, check=lambda *_: "verified")
    assert read()["report"] == "REPORTED"
    path = tmp_path / "network-gate-state.json"
    orig = path.read_bytes()
    path.write_bytes(b'{"updatedAt":')
    assert read()["report"] == "UNKNOWN"
    path.write_bytes(orig)
    lock = ld.win32file.CreateFile(
        str(path), ld.win32con.GENERIC_WRITE, 0, None, ld.win32con.OPEN_EXISTING, 0, None
    )
    try:
        timer = threading.Timer(0.045, lock.Close)
        timer.start()
        assert read()["report"] == "REPORTED"
    finally:
        timer.join()
    state["networkPaused"] = True
    (tmp_path / "state.json").write_text(json.dumps(state), encoding="utf-8")
    path.write_bytes(b'{"updatedAt":')
    assert read()["report"] == "CLOSED"


@pytest.mark.parametrize(
    "token,host,env,out",
    [
        (".anthropic.com", "api.anthropic.com", True, True),
        ("*.claude.ai", "claude.ai", False, False),
        ("*.claude.ai", "www.claude.ai", False, True),
        ("claude.ai", "notclaude.ai", True, False),
        ("api.openai.com:80", "api.openai.com", False, False),
        ("api.openai.com:443", "api.openai.com", False, True),
        ("<local>", "chatgpt.com", False, False),
        ("*", "accounts.google.com", True, True),
        ("127.*", "www.google.com", False, False),
    ],
)
def test_bypass(token, host, env, out):
    assert localcheck.matches(token, host, env) == out


def test_guard_without_process_permission(monkeypatch):
    def deny(*a, **k):
        raise guard.psutil.AccessDenied()

    monkeypatch.setattr(guard.psutil, "Process", deny)
    state, gate, dog, cfg = vector.guard_sample()
    ident = guard.guard_identity(state, gate, dog)
    assert ident == "unavailable"
    assert contract.guard_report(state, gate, dog, cfg, vector.NOW, identities=ident) == "REPORTED"


def test_sqlite_full(h):
    h.db.execute("create table disk_test(k blob)")
    size = h.db.execute("PRAGMA page_count").fetchone()[0]
    h.db.execute("PRAGMA max_page_count=" + str(size))
    h.db.execute(
        "CREATE TEMP TRIGGER limit_space BEFORE INSERT ON request_budget BEGIN INSERT INTO disk_test values(zeroblob(131072)); END"
    )
    req = h.req("CLOUDFLARE", b"Z" * 16)
    with pytest.raises(sqlite3.OperationalError) as problem:
        limits.reserve(h.db, req, h.at, h.cfg)
    assert problem.value.sqlite_errorcode == sqlite3.SQLITE_FULL
    assert limits.state(h.db, "CF")["last"] == 0
    assert repo.load(h.db, h.l)[0] == h.p


@pytest.mark.parametrize("source", ["CLOUDFLARE", "IPINFO_PUBLIC", "IPINFO_LITE", "PROXY_V6"])
def test_proxy_real_socket_no_fallback(source, monkeypatch):
    """Exercise the actual HTTPX transport against a refusing loopback stub. Block non-local sockets."""
    import ipaddress
    from urllib.parse import urlsplit

    requests = []
    unexpected = []
    auth = "synthetic_token_88001" if source == "IPINFO_LITE" else None
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex
    orig_dns = socket.getaddrinfo

    def allowed(addr):
        if isinstance(addr, tuple) and str(addr[0]) not in ("127.0.0.1", "::1"):
            unexpected.append("non-loopback")
            raise OSError("NO_NETWORK")

    def connect(s, addr):
        allowed(addr)
        return orig_connect(s, addr)

    def connect_ex(s, addr):
        allowed(addr)
        return orig_connect_ex(s, addr)

    def resolve(host, *a, **kw):
        allowed((host, 0))
        return orig_dns(host, *a, **kw)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "*")

    async def exercise():
        async def stub(reader, writer):
            try:
                raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
                requests.append(raw)
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(stub, "127.0.0.1", 0)
        async with server:
            port = server.sockets[0].getsockname()[1]
            return await sources.perform(
                dict(source=source), "192.0.2.21", port, 2, 45, auth, threading.Event()
            )

    r = asyncio.run(exercise())
    assert r["kind"] == "PROXY_REFUSED"
    assert len(requests) == 1 and not unexpected
    host = urlsplit(sources.URL[source]).hostname
    assert requests[0].startswith(f"CONNECT {host}:443 HTTP/1.1".encode())
    assert b"synthetic_token_88001" not in requests[0] and b"cookie" not in requests[0].lower()


def test_guard_notice_filters_short_reports():
    n = incidents.GuardNotices()
    assert n.observe("CLOSED", 42, "unavailable", 100.0) is None
    assert n.observe("CLOSED", 42, "unavailable", 104.999) is None
    assert n.observe("REPORTED", None, "verified", 105.5) is None
    assert n.observe("CLOSED", 48, "unavailable", 120.0) is None
    assert n.observe("CLOSED", 48, "unavailable", 125.0) == "PAUSED"
    assert n.observe("CLOSED", 48, "unavailable", 134.0) is None
    assert n.observe("REPORTED", None, "verified", 139.0) == "RECOVERED"
    assert n.observe("REPORTED", None, "verified", 140.0) is None


def test_guard_notice_identity():
    n = incidents.GuardNotices()
    assert n.observe("CLOSED", 10, "mismatch", 0) == "IDENTITY"
    assert n.observe("UNKNOWN", 10, "unavailable", 1) is None
    assert n.observe("CLOSED", 10, "mismatch", 2) is None
    assert n.observe("REPORTED", None, "verified", 3) == "RECOVERED"


def test_unknown_is_not_confirmed_restart():
    n = incidents.GuardNotices()
    assert n.observe("CLOSED", 10, "unavailable", 0) is None
    assert n.observe("UNKNOWN", 10, "unavailable", 3) is None
    assert n.observe("CLOSED", 10, "unavailable", 6) is None
    assert n.observe("CLOSED", 10, "unavailable", 11) == "PAUSED"


def test_delayed_proxy_start(tmp_path, monkeypatch):
    import types
    from fakes import FakeHost

    host = FakeHost(tmp_path)
    local = ld.LocalStore(tmp_path)
    monkeypatch.setattr(localcheck, "system_config", lambda _: ("CHANGED", "已关闭", None, []))
    monkeypatch.setattr(localcheck, "claude_config", lambda _: ("OK", [], False))
    monkeypatch.setattr(localcheck, "processes", lambda _: ("UNKNOWN", []))
    monkeypatch.setattr(localcheck.psutil, "net_if_stats", lambda: {})
    monkeypatch.setattr(localcheck.psutil, "net_if_addrs", lambda: {})
    monkeypatch.setattr(localcheck.routes, "interface", lambda _: None)
    monkeypatch.setattr(localcheck.routes, "table", lambda: [])
    cfg = host.read()["cfg"]
    assert localcheck.inspect(cfg, local.digest)["status"] == "UNKNOWN"
    monkeypatch.setattr(localcheck, "system_config", lambda _: ("CHANGED", "127.0.0.1:2020", [], []))
    assert localcheck.inspect(cfg, local.digest)["status"] == "CHANGED"


def test_guard_ledger_is_immediate(h):
    import judgement

    f = h.frame()
    f["guard"] = "CLOSED"
    f["reason"] = "GUARD"
    opened = judgement.local_transition(h.db, h.l, h.p, f, h.at)
    assert judgement.view(f, opened)[1].guard == "RED"
    assert repo.histories(h.db)["interruptions"][0]["closed_ms"] is None
    h.step(1)
    f = h.frame()
    opened = judgement.local_transition(h.db, h.l, h.p, f, h.at)
    assert not opened
    row = repo.histories(h.db)["interruptions"][0]
    assert row["closed_ms"] - row["at"] == 1000 and row["resolution"] == "RECOVERED"
