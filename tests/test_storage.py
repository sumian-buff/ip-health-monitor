import sys
import sqlite3
import threading
from pathlib import Path
import pytest
from conftest import *


def test_protected(h):
    secret = "xTest-987654321"
    h.l.save_token(secret)
    assert h.l.lite_token() == secret
    h.pair("US", "US")
    h.step()
    h.pair(dict(kind="EXIT_CHANGED", seen_ip=ALT, country="RU"), "US")
    for path in h.l.root.iterdir():
        if path.is_file():
            data = path.read_bytes()
            for word in (secret, ADDR, ALT):
                assert word.encode() not in data and word.encode("utf-16le") not in data
    info = ld.win32security.GetNamedSecurityInfo(
        str(h.l.root), ld.win32security.SE_FILE_OBJECT, ld.win32security.DACL_SECURITY_INFORMATION
    )
    acl = info.GetSecurityDescriptorDacl()
    assert acl.GetAceCount() == 1 and acl.GetAce(0)[2] == ld.user_sid()


def test_config_damage_and_repair(h):
    before = h.l.config.read_bytes()
    h.l.config.write_text('{"invalid":2}', encoding="utf-8")
    with pytest.raises(ValueError):
        repo.load(h.db, h.l)
    assert repo.repair(h.db, h.l)
    assert h.l.config.read_bytes() == before
    assert repo.load(h.db, h.l) == (h.p, h.cfg)


def test_config_interruption(h, monkeypatch):
    new = copy.deepcopy(h.cfg)
    new["startup"]["mini_window"] = not h.cfg["startup"]["mini_window"]

    def no_write(_):
        raise OSError("disk unplugged")

    with monkeypatch.context() as m:
        m.setattr(h.l, "save_config", no_write)
        with pytest.raises(OSError):
            repo.change_settings(h.db, h.l, new, h.p, h.at)
    with pytest.raises(ValueError):
        repo.load(h.db, h.l)
    assert repo.repair(h.db, h.l)
    assert repo.load(h.db, h.l) == (h.p, new)


def test_foreign(h):
    path = h.l.root / "unknown.db"
    db = sqlite3.connect(path)
    db.execute("create table other(i text)")
    db.close()
    old = path.read_bytes()
    with pytest.raises(ValueError):
        ledger.connect(path, h.l.ddl)
    assert path.read_bytes() == old


def test_refuse_changed_approved(h):
    g, n = simulated(h.l)
    for addr in (ADDR, ALT):
        with pytest.raises(ValueError):
            repo.bind(h.db, h.l, h.cfg, h.p, addr, g, n, h.at, confirmed=(addr == ALT))
    assert repo.load(h.db, h.l)[0] == h.p


def test_wrong_hash(h):
    c = copy.deepcopy(h.cfg)
    c["reviews"]["spur_days"] = 14
    h.l.save_config(c)
    with pytest.raises(ValueError):
        repo.load(h.db, h.l)


def test_transaction_rollback(h):
    h.db.execute(
        "CREATE TRIGGER force_rollback BEFORE INSERT ON request_budget BEGIN SELECT RAISE(ABORT,'disk_full'); END;"
    )
    with pytest.raises(sqlite3.IntegrityError):
        limits.reserve(h.db, h.req("CLOUDFLARE", secrets.token_bytes(16)), h.at, h.cfg)
    assert limits.state(h.db, "CF")["last"] == 0
    assert not h.db.execute("select * from request_budget").fetchall()


def test_locked(h):
    other = sqlite3.connect(h.l.db)
    h.db.execute("PRAGMA busy_timeout=50")
    try:
        other.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError):
            limits.reserve(h.db, h.req("CLOUDFLARE", secrets.token_bytes(16)), h.at, h.cfg)
        assert limits.state(h.db, "CF")["last"] == 0
    finally:
        other.rollback()
        other.close()


def test_single_export(h):
    h.pair("US", "US")
    h.step()
    h.pair(dict(kind="EXIT_CHANGED", seen_ip=ALT, country="US"), "US")
    data = repo.export(h.db, h.l, h.p["alias"], include=True)
    assert ADDR in data and ALT not in data
    assert ADDR not in repo.export(h.db, h.l)
    assert repo.export(h.db, h.l) != repo.export(h.db, h.l)
    with pytest.raises(ValueError):
        repo.export(h.db, h.l, None, include=True)
    with pytest.raises(ValueError):
        repo.save_report(h.db, h.l, h.l.config, data, True, h.at)


def test_link(tmp_path):
    target = Path(sys.executable)
    path = tmp_path / "IPMonitor-test.lnk"
    assert ld.shortcut(path, target, "create")
    assert ld.shortcut(path, target, "check")
    with pytest.raises(ValueError):
        ld.shortcut(path, target, "remove", False)
    assert path.exists()
    assert not ld.shortcut(path, target, "remove")
    assert not path.exists()
    path.write_bytes(b"not a shortcut")
    with pytest.raises(Exception):
        ld.shortcut(path, target, "remove")
    assert path.read_bytes() == b"not a shortcut"


def test_real_file_lock(tmp_path):
    p = tmp_path / "state.json"
    p.write_text('{"foo":1}', encoding="utf-8")
    lock = ld.win32file.CreateFile(
        str(p), ld.win32con.GENERIC_WRITE, 0, None, ld.win32con.OPEN_EXISTING, 0, None
    )
    try:
        assert guard.get_obj(p) == {}
    finally:
        lock.Close()
    assert guard.get_obj(p) == {"foo": 1}
    p.write_text('{"foo":', encoding="utf-8")
    assert guard.get_obj(p) == {}
    p.write_text('{"foo":1,"foo":2}', encoding="utf-8")
    assert guard.get_obj(p) == {}
    p.write_bytes(b" " * 1024 * 1024 + b"{}")
    assert guard.get_obj(p) == {}


def test_retention(h):
    h.pair("RU", "US")
    h.step(92 * 86400)
    repo.clean(h.db, h.at)
    assert not h.db.execute("select * from observation").fetchall()
    assert incidents.active(h.db) and repo.current(h.db)["revision"] == 1
