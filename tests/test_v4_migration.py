"""Synthetic 3.2 on its original DDL, deterministic failure injection, no profile access."""
import contextlib,sqlite3,secrets,os,shutil
from pathlib import Path
import pytest
from conftest import ADDR,ALT
import ledger,localdata as ld,upgrade,repository as repo,contract,incidents

def prior(root,*,mode="verified"):
    local=ld.LocalStore(root)
    cfg=ld.read_json(Path(__file__).with_name("defaults301.json"))
    local.save_token("synthetic_fixture_only")
    cfg["startup"]["mini_window"]=False
    at=ld.now()-3600000
    with contextlib.closing(sqlite3.connect(local.db,isolation_level=None)) as db:
        db.row_factory=sqlite3.Row
        db.executescript(Path(__file__).with_name("legacy301.sql").read_text("utf8"))
        db.executescript("""CREATE TABLE preferences(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL REFERENCES baseline,
          hash BLOB NOT NULL CHECK(length(hash)=32),payload BLOB NOT NULL,accepted_ms INTEGER NOT NULL) STRICT;
          CREATE TABLE site_enrolled(sid TEXT PRIMARY KEY,since_ms INTEGER NOT NULL,removed_ms INTEGER) STRICT;
          CREATE TABLE bucket_detail(bucket TEXT PRIMARY KEY REFERENCES source_limit,reason TEXT NOT NULL,
          clock_hold INTEGER NOT NULL CHECK(clock_hold IN (0,1)),max_delay INTEGER NOT NULL) STRICT;""")
        for i,ip in enumerate((ADDR,ALT)):
            key=contract.ip_key(local.secret,ip)
            ledger.install_baseline(db,previous=i,chosen=key,route_key=local.digest("route",i),config_hash=local.digest("config",cfg),
              approved_hash=local.digest("approval",[ip]),port=10808,now_ms=at,confirmed=True,approved_keys=[key],
              identity=(4,ld.protect(ip.encode("ascii")),ld.alias()),on_accept=lambda c,r:repo.preferences(c,local,cfg,r,at))
            at+=5000
        ld.atomic(local.config,ld.canonical(cfg))
        for b in ("CF","IPINFO","PROXY_V6"):
            last=0 if b=="PROXY_V6" else at+400000
            pause=b=="PROXY_V6"
            hold="SECURITY_HOLD" if mode=="tls" else "CLOCK_HOLD"
            db.execute("INSERT INTO source_limit VALUES(?,?,?,NULL,0,?)",(b,last,21600 if pause else 300,hold if pause else "RUN"))
            db.execute("INSERT INTO bucket_detail VALUES(?,?,?,0)",(b,("NONE" if mode!="tls" else "TLS_INVALID") if pause else "OK",int(pause)))
        incidents.manual(db,local,dict(key=key),cfg,"MUSE","SAME","UNEXPECTED","RU",at)
        if mode!="unknown":db.execute("INSERT INTO activity(at_ms,kind,actor,code) VALUES(?,'CLOCK_JUMP','SYSTEM','CLOCK_JUMP')",(at,))
        epoch=secrets.token_bytes(16)
        for n,elapsed in enumerate((10000,310000 if mode!="early" else 309000)):
            moment=at+elapsed
            batch=secrets.token_bytes(16)
            if mode=="epoch":epoch=secrets.token_bytes(16)
            for i,source in enumerate(("CLOUDFLARE","IPINFO_PUBLIC")):
                stamp=moment+1000*i
                k="IPINFO" if i else "CF"
                sample=secrets.token_bytes(16)
                db.execute("INSERT INTO request_budget VALUES(?,?,?)",(sample,k,stamp-500))
                db.execute("""INSERT INTO observation(revision,epoch,sample_id,batch_id,captured_ms,source,outcome,ip_key,country,
                 warp,gateway,http_status,date_delta_ms) VALUES(2,?,?,?,?,?,'OK',?,'US',?,?,200,?)""",
                 (epoch,sample,batch,stamp,source,key,"off" if not i else None,"off" if not i else None,30000 if mode!="offset" else 30001))
                if not n:
                    db.execute("""INSERT INTO activity(at_ms,kind,actor,code) VALUES(?,'CIRCUIT_RESUME','SYSTEM',?)""",(stamp+5,k+"_RUN"))
            db.execute("""INSERT INTO decision_snapshot VALUES(NULL,?,2,?,?,'3.1','GREEN','GREEN','YELLOW','GREEN','GREEN',0,'YELLOW','SITE_REGION')""",(moment+1010,epoch,batch))
        upgrade.check(db)
    return local

def status(file):
    with contextlib.closing(upgrade.readonly(file)) as db:return db.execute("pragma user_version").fetchone()[0]

@pytest.mark.parametrize("mode",["verified","unknown","offset","early","epoch","tls"])
def test_V13_V23_migration(tmp_path,mode):
    local=prior(tmp_path,mode=mode)
    backup=upgrade.ensure_current(local)
    assert backup.is_dir() and status(backup/local.db.name)==301 and status(local.db)==400
    assert upgrade.ensure_current(local) is None
    loaded=ld.LocalStore(tmp_path)
    with contextlib.closing(ledger.connect(loaded.db,loaded.ddl)) as db:
        pin,cfg,_=repo.prepare(db,loaded,ld.now())
        assert pin["rev"]==2 and pin["ip"]==ALT
        assert loaded.lite_token()=="synthetic_fixture_only"
        assert cfg["reviews"]["google_days"]==7 and not cfg["startup"]["mini_window"]
        assert not any(cfg["extras"][v] for v in ('terminal','reputation','proxy_autostart'))
        assert cfg["extras"]["protection"] and cfg["profile"]=="guarded"
        assert db.execute("select count(*) from decision_snapshot where policy='3.1'").fetchone()[0]==2
        assert db.execute("select count(*) from request_budget").fetchone()[0]==4
        assert db.execute("select count(*) from incident where closed_ms is null").fetchone()[0]==1
        assert db.execute("select count(*) from observation where source='PROXY_V6'").fetchone()[0]==0
        assert db.execute("select state from source_limit where bucket='PROXY_V6'").fetchone()[0]==("RUN" if mode=="verified" else "SECURITY_HOLD" if mode=="tls" else "CLOCK_HOLD")
        assert not db.execute("pragma foreign_key_check").fetchall()

@pytest.mark.parametrize("point",["backup","copy","before_commit","replace_db","replace_cfg"])
def test_V24_injected_fault(tmp_path,point):
    old=prior(tmp_path)
    def interrupt(stage):
        if stage==point:raise OSError("simulated")
    with pytest.raises(OSError):upgrade.ensure_current(old,hook=interrupt)
    assert status(old.db)==301 and ld.read_json(old.config)["schema_version"]==3
    assert not (old.root/"upgrading.json").exists()
    assert upgrade.ensure_current(old)
    assert status(old.db)==400 and ld.read_json(old.config)["schema_version"]==4

def test_V24_corrupt_preferences_and_space(tmp_path,monkeypatch):
    old=prior(tmp_path)
    stat=shutil.disk_usage(tmp_path)
    with monkeypatch.context() as change:
        change.setattr(shutil,"disk_usage",lambda p:stat._replace(free=1))
        with pytest.raises(ValueError,match="NOT_ENOUGH_SPACE"):upgrade.ensure_current(old)
    with contextlib.closing(sqlite3.connect(old.db,isolation_level=None)) as db:
        db.execute("UPDATE preferences SET payload=X'0000' WHERE id=1")
    with pytest.raises(Exception):upgrade.ensure_current(old)
    assert status(old.db)==301 and ld.read_json(old.config)["schema_version"]==3

def test_V24_interrupted_swap(tmp_path):
    old=prior(tmp_path)
    saved=upgrade.ensure_current(old)
    ld.atomic(old.root/"upgrading.json",ld.filebytes(saved/"backup.json"))
    ld.atomic(old.config,ld.filebytes(saved/"settings.json"))
    newer=ld.LocalStore(old.root)
    assert status(newer.db)==400 and newer.settings()['profile']=='guarded'
    assert not (old.root/"upgrading.json").exists()
