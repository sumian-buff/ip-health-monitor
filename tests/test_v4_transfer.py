"""The independent tool uses synthetic manifests under pytest's sandbox only."""
import contextlib
import secrets
import sqlite3
from pathlib import Path

import pytest

import localdata as ld
import upgrade
from manager import transfer as t
from manager import upgrade_tool as ui
from test_v4_migration import prior, status


def media(folder, ver, monkeypatch):
    folder.mkdir(parents=True)
    program = folder / t.MAIN
    program.write_bytes(("fake executable " + ver).encode())
    content = ld.canonical(dict(version=ver, hash={t.MAIN:t.fingerprint(program)}))
    monkeypatch.setitem(t.HASHES, ver, t.digest(content))
    ld.atomic(folder.parent / t.INSTALL, content)


@pytest.fixture
def transfer(tmp_path, monkeypatch):
    s = t.Switch(tmp_path / "media", home=tmp_path / "data", programs=tmp_path / "programs",
                 menu=tmp_path / "菜单.lnk", start=tmp_path / "登录.lnk")
    prior(s.home)
    media(s.root / t.V3, t.V3, monkeypatch)
    media(s.media / "IPHealthMonitor", t.V4, monkeypatch)
    for k in ("menu", "signin", "parent"):
        assert ld.shortcut(s.path(k), s.executable(t.V3), "create", k == "signin")
    return s


def check(s, version):
    assert not s.journal.exists() and s.current() == version
    assert status(s.home / t.DB) == (301 if version == t.V3 else 400)
    assert ld.read_json(s.home / t.SETTINGS)["schema_version"] == (3 if version == t.V3 else 4)
    assert set(s.links(version)) == {"signin", "menu", "parent"}
    assert t.View(s.home).validate(version)[0]


def test_V24_roundtrip(transfer):
    s = transfer
    original = t.View(s.home).validate(t.V3)
    assert s.switch(t.V4) == t.V4
    check(s,t.V4)
    assert s.switch(t.V4) == t.V4
    with contextlib.closing(sqlite3.connect(s.path(t.DB),isolation_level=None)) as d:
        from limits import init
        init(d)
        now = ld.now()
        d.execute("UPDATE source_limit SET state='SECURITY_HOLD',server_until_ms=? WHERE bucket='CF'",(now+9999,))
        d.execute("UPDATE source_limit SET state='PAUSED',failures=2 WHERE bucket='IPINFO'")
        d.execute("UPDATE source_extra SET retry_at=? WHERE bucket='IPINFO'",(now+900000,))
        d.execute("INSERT INTO request_budget VALUES(?,'CF',?)",(secrets.token_bytes(16),now))
        d.execute("""INSERT INTO decision_snapshot VALUES(NULL,?,2,?,?,'4.0','GREEN','GREEN',
            'YELLOW','GREEN','GREEN',0,'YELLOW','SITE_REGION')""",(now,secrets.token_bytes(16),secrets.token_bytes(16)))
    assert s.switch(t.V3) == t.V3
    check(s,t.V3)
    assert t.View(s.home).validate(t.V3) == original
    archives = [f for f in s.home.glob('installation-backup-*/observations.db') if status(f)==400]
    assert len(archives)==1
    with t.database(archives[0],400) as d:
        assert d.execute("SELECT count(*) FROM decision_snapshot WHERE policy='4.0'").fetchone()[0]==1
    with t.database(s.path(t.DB),301) as d:
        assert d.execute("SELECT count(*) FROM decision_snapshot WHERE policy='3.1'").fetchone()[0]==2
        assert d.execute("SELECT count(*) FROM request_budget").fetchone()[0]==5
        assert d.execute("SELECT count(*) FROM incident WHERE closed_ms IS NULL").fetchone()[0]==1
        for code, value, state in (("CF",now+9999,"SECURITY_HOLD"),("IPINFO",now+900000,"PAUSED")):
            assert tuple(d.execute("SELECT server_until_ms,state FROM source_limit WHERE bucket=?",(code,)).fetchone())==(value,state)
        assert d.execute("PRAGMA foreign_key_check").fetchall()==[]
    assert s.switch(t.V4)==t.V4
    check(s,t.V4)
    assert s.switch(t.V3)==t.V3
    check(s,t.V3)


@pytest.mark.parametrize("stage",["archive","converted",t.DB,t.SETTINGS,"menu","signin","parent",t.INSTALL,"verified"])
@pytest.mark.parametrize("ver",[t.V3,t.V4])
def test_V24_transfer_interrupt(transfer,stage,ver):
    s = transfer
    if ver == t.V4:
        s.switch(t.V4)
    keys = (t.DB,t.SETTINGS,"menu","signin","parent",t.INSTALL)
    before = [s.path(k).read_bytes() for k in keys]
    def hook(where):
        if where == stage:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        s.switch(t.V4 if ver==t.V3 else t.V3,hook)
    if s.journal.exists():
        with pytest.raises(ValueError,match="RECOVERY"):
            s.switch(ver)
        assert s.recover()==ver
    check(s,ver)
    assert before==[s.path(k).read_bytes() for k in keys]


def test_V24_transfer_exception(transfer):
    s = transfer
    def hook(where):
        if where == "menu":
            raise OSError("fixture")
    with pytest.raises(OSError):
        s.switch(t.V4,hook)
    check(s,t.V3)


def test_V24_lock(transfer):
    s=transfer
    with contextlib.closing(sqlite3.connect(s.path(t.DB))) as db:
        db.execute("BEGIN EXCLUSIVE")
        with pytest.raises((sqlite3.OperationalError,ValueError)):
            s.switch(t.V4)
        db.rollback()
    check(s,t.V3)


@pytest.mark.parametrize("mode",["backup","identity","shortcut","path","binary","media","newrecord","reputation","settings"])
def test_V24_foreign_or_unsupported(transfer,mode):
    s=transfer
    if mode=="media":
        (s.media / "IPHealthMonitor" / t.MAIN).write_bytes(b"other")
        with pytest.raises(ValueError,match="PROGRAM"):
            s.switch(t.V4)
        check(s,t.V3)
        return
    s.switch(t.V4)
    if mode=="identity":
        ld.atomic(s.home / t.ID,ld.protect(b"X"*32))
    elif mode=="shortcut":
        s.path("menu").unlink()
        ld.shortcut(s.path("menu"),s.executable(t.V3),"create",False)
    elif mode=="backup":
        (s.earlier()[0]/"settings.json").write_bytes(b"other")
    elif mode=="path":
        (s.home/"ipcheck-path.bin").write_bytes(b"not-ours")
    elif mode=="binary":
        s.executable(t.V3).write_bytes(b"other")
    elif mode=="settings":
        ld.atomic(s.path(t.SETTINGS),b"{}")
    elif mode=="reputation":
        with contextlib.closing(sqlite3.connect(s.path(t.DB),isolation_level=None)) as db:
            from limits import init
            init(db)
            db.execute("UPDATE source_limit SET last_attempt_ms=4 WHERE bucket='REPUTATION'")
    else:
        def hook(point):
            if point==t.DB:
                raise KeyboardInterrupt
        with pytest.raises(KeyboardInterrupt):
            s.switch(t.V3,hook)
        ld.atomic(s.path(t.SETTINGS),b'{"schema_version":4}')
        with pytest.raises(ValueError,match="RECOVERY"):
            s.recover()
        assert s.path(t.SETTINGS).read_bytes()==b'{"schema_version":4}'
        return
    before=[s.path(k).read_bytes() for k in (t.DB,t.SETTINGS,t.INSTALL,"menu")]
    with pytest.raises(ValueError):
        s.switch(t.V3)
    assert before==[s.path(k).read_bytes() for k in (t.DB,t.SETTINGS,t.INSTALL,"menu")]
    assert status(s.path(t.DB))==400 and s.current()==t.V4


def test_V24_user_cancel(transfer,monkeypatch):
    monkeypatch.setattr(ui,"single_writer",lambda root: contextlib.nullcontext())
    monkeypatch.setattr(ui,"message",lambda *a,**kw:False)
    ui.run(transfer)
    check(transfer,t.V3)
    assert not list(transfer.home.glob("installation-backup-*"))
