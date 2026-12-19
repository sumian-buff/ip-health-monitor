"""Side-by-side migration. Old bytes stay in the owner's rollback directory."""
from __future__ import annotations
import contextlib, os, sqlite3, hashlib, shutil, secrets, re
from pathlib import Path
import contract
import ledger
import localdata as ld

DATA = ("observations.db","settings.json","identity.bin","lamp.json","lite.bin")
def guard_config(old):
    contract.validate_config(old,ld.read_json(ld.ASSET/"legacy.schema.json"))
    return dict(old,profile="guarded",schema_version=4,extras=dict(
        ld.read_json(ld.ASSET/"config.json")["extras"],protection=True))

def check(db):
    if db.execute("PRAGMA integrity_check").fetchall()[0][0]!="ok" or db.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("DATABASE_INTEGRITY")

def readonly(path):
    return sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2,isolation_level=None)

def restore(local,marker):
    meta=ld.read_json(marker)
    folder=meta["backup"]
    if not re.fullmatch("rollback-301-[a-f0-9]{16}",folder):
        raise ValueError("DATABASE_INTEGRITY")
    backup=local.root/folder
    if backup.is_symlink() or backup.resolve().parent!=local.root.resolve():
        raise ValueError("UNSAFE_HOME")
    if ld.reveal(bytes.fromhex(meta["proof"]))!=ld.canonical([folder,meta["files"]]):
        raise ValueError("DATABASE_INTEGRITY")
    for name in ("observations.db","settings.json"):
        if name not in meta['files']:
            if name=="settings.json" and local.config.exists():
                raise ValueError('CONFIG_BINDING')
            continue
        data=ld.filebytes(backup/name,512*1024**2)
        if hashlib.sha256(data).hexdigest()!=meta["files"][name]:
            raise ValueError("DATABASE_INTEGRITY")
        ld.atomic(local.root/name,data)
    marker.unlink()

def ensure_current(local,*,hook=lambda stage:None):
    marker=local.root/"upgrading.json"
    if marker.exists():
        restore(local,marker)
    if not local.db.exists():
        return
    with contextlib.closing(readonly(local.db)) as old:
        version=old.execute("PRAGMA user_version").fetchone()[0]
        if version!=301:
            return
        if old.execute("PRAGMA application_id").fetchone()[0]!=ledger.ID:
            raise ValueError("DATABASE_VERSION")
        check(old)
        if shutil.disk_usage(local.root).free < local.db.stat().st_size*4+8_388_608:
            raise ValueError("NOT_ENOUGH_SPACE")
        saved=ld.user_dir(local.root/("rollback-301-"+secrets.token_hex(8)))
        files={}
        for name in DATA:
            if name=="observations.db":
                with contextlib.closing(sqlite3.connect(saved/name)) as dest:
                    old.backup(dest)
            elif (local.root/name).is_file():
                ld.atomic(saved/name,ld.filebytes(local.root/name))
            else:
                continue
            files[name]=hashlib.sha256((saved/name).read_bytes()).hexdigest()
        hook("backup")
    meta=dict(backup=saved.name,files=files,proof=ld.protect(ld.canonical([saved.name,files])).hex())
    ld.atomic(saved/"backup.json",ld.canonical(meta))
    temp=saved/"new.db"
    with contextlib.closing(ledger.connect(temp,local.ddl)) as new:
        import repository as repo
        new.execute("ATTACH DATABASE ? AS prior", (str(saved/"observations.db"),))
        new.execute("PRAGMA trusted_schema=OFF")
        new.row_factory=sqlite3.Row
        cfg=None
        with ledger.write_tx(new):
            # Import parent rows before all dependents, with FK checks enabled.
            triggers=list(new.execute("SELECT name,sql FROM main.sqlite_schema WHERE type='trigger'"))
            for name,statement in triggers:
                new.execute(f'DROP TRIGGER main."{name}"')
            allowed={r[0] for r in new.execute("SELECT name FROM main.sqlite_schema WHERE type='table'")}
            transfer={r[0] for r in new.execute("SELECT name FROM prior.sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            if not transfer.issubset(allowed) or "baseline" not in transfer:
                raise ValueError("DATABASE_VERSION")
            order=["ip_identity","source_limit","baseline","incident"]
            for table in sorted(transfer,key=lambda k:order.index(k) if k in order else 9):
                new.execute(f'INSERT INTO main."{table}" SELECT * FROM prior."{table}"')
                if new.execute(f'SELECT count(*) FROM main."{table}"').fetchone()[0]!=new.execute(f'SELECT count(*) FROM prior."{table}"').fetchone()[0]:
                    raise ValueError("DATABASE_INTEGRITY")
            for name,statement in triggers:
                new.execute(statement)
            hook("copy")
            row=repo.current(new)
            if row:
                legacy=repo.accepted_config(new,local,row,legacy=True)
                if legacy!=ld.read_json(local.config):
                    raise ValueError("CONFIG_BINDING")
                cfg=local.verify_config(guard_config(legacy))
                digest=local.digest("settings",cfg,row["revision"],row["ip_key"].hex(),row["route_key"].hex(),
                    row["approval_set_hash"].hex(),row["config_hash"].hex())
                new.execute("UPDATE preferences SET hash=?,payload=? WHERE id=1",(digest,ld.protect(ld.canonical(cfg))))
                if repo.accepted_config(new,local,row)!=cfg:
                    raise ValueError("CONFIG_BINDING")
                resolve_legacy_clock(new,cfg)
            elif local.config.exists():
                raise ValueError("BASELINE_MISSING")
            for item in new.execute("SELECT ip_box,ip_key FROM ip_identity"):
                addr=ld.reveal(item[0]).decode('ascii')
                if item[1]!=contract.ip_key(local.secret,addr):
                    raise ValueError("IDENTITY")
        new.execute("DETACH DATABASE prior")
        check(new)
    hook("before_commit")
    ld.atomic(marker,ld.canonical(meta))
    try:
        os.replace(temp,local.db)
        hook("replace_db")
        if cfg: local.save_config(cfg)
        hook("replace_cfg")
        with contextlib.closing(ledger.connect(local.db,local.ddl)) as fresh:
            fresh.row_factory=sqlite3.Row
            check(fresh)
            repo.load(fresh,local)
        marker.unlink()
    except BaseException:
        restore(local,marker)
        raise
    return saved


def resolve_legacy_clock(db,cfg):
    """Clear only an unused V6 timer with a unique, auditable two-round old clock recovery."""
    if cfg["ipv6"]["proxy_observation"]:return False
    row=db.execute("""SELECT last_attempt_ms,server_until_ms,failures,state,reason,clock_hold,max_delay
                 FROM source_limit JOIN bucket_detail USING(bucket) WHERE bucket='PROXY_V6'""").fetchone()
    if not row or tuple(row)!=(0,None,0,'CLOCK_HOLD','NONE',1,0):return False
    if db.execute("SELECT 1 FROM request_budget WHERE bucket='PROXY_V6' UNION ALL SELECT 1 FROM observation WHERE source='PROXY_V6'").fetchone():return False
    if db.execute("SELECT 1 FROM source_limit JOIN bucket_detail USING(bucket) WHERE bucket IN ('CF','IPINFO') AND (state<>'RUN' OR clock_hold<>0 OR failures<>0)").fetchone():return False
    if db.execute("SELECT count(*) FROM source_limit WHERE bucket IN ('CF','IPINFO')").fetchone()[0]!=2:return False
    jumps=db.execute("SELECT at_ms FROM activity WHERE kind='CLOCK_JUMP' AND code='CLOCK_JUMP'").fetchall()
    if len(jumps)!=1:return False
    jump=jumps[0][0]
    if db.execute("SELECT 1 FROM activity WHERE at_ms>=? AND kind='CIRCUIT_OPEN'",(jump,)).fetchone():return False
    if db.execute("SELECT 1 FROM incident WHERE reason='CLOCK' AND closed_ms IS NULL").fetchone():return False
    rows=db.execute("""SELECT c.epoch,c.batch_id,c.captured_ms,i.captured_ms
        FROM observation c JOIN observation i USING(batch_id,revision,epoch,ip_key)
        JOIN baseline b ON b.revision=c.revision AND c.ip_key=b.ip_key
        WHERE b.retired_ms IS NULL AND c.captured_ms>? AND c.source='CLOUDFLARE'
          AND i.source=? AND i.captured_ms-c.captured_ms BETWEEN 0 AND 90000
          AND c.country=b.country AND i.country=b.country AND c.outcome='OK' AND i.outcome='OK'
          AND c.warp='off' AND c.gateway='off' AND (b.expected_asn IS NULL OR b.expected_asn=i.asn)
          AND abs(c.date_delta_ms)<=30000 AND abs(i.date_delta_ms)<=30000
        ORDER BY c.captured_ms LIMIT 2""",(jump,"IPINFO_LITE" if cfg["sources"]["ipinfo_plan"]=="lite" else "IPINFO_PUBLIC")).fetchall()
    if len(rows)!=2:return False
    a,b=rows
    if a[0]!=b[0] or a[1]==b[1] or b[3]-a[3]<300000:return False
    for code,t in (("CF_RUN",a[2]),("IPINFO_RUN",a[3])):
        if not db.execute("SELECT 1 FROM activity WHERE kind='CIRCUIT_RESUME' AND code=? AND at_ms BETWEEN ? AND ?",(code,t,t+5000)).fetchone():return False
    if not db.execute("SELECT 1 FROM decision_snapshot WHERE batch_id=? AND epoch=? AND guard='GREEN' AND route='GREEN' AND policy='3.1'",(b[1],b[0])).fetchone():return False
    if db.execute("""SELECT 1 FROM observation WHERE captured_ms>? AND captured_ms<=? AND source IN ('CLOUDFLARE','IPINFO_LITE','IPINFO_PUBLIC')
                      AND batch_id NOT IN (?,?)""",(jump,b[3],a[1],b[1])).fetchone():return False
    db.execute("UPDATE source_limit SET state='RUN' WHERE bucket='PROXY_V6'")
    db.execute("UPDATE bucket_detail SET clock_hold=0 WHERE bucket='PROXY_V6'")
    db.execute("INSERT INTO activity(at_ms,kind,actor,code) VALUES(?,'CIRCUIT_RESUME','SYSTEM','PROXY_V6_CLOCK_VERIFIED')",(ld.now(),))
    return True
