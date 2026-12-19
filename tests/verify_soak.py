"""Audit known worker PIDs and clean only a failed synthetic profile within this run."""
from pathlib import Path
import json,os,sys,sqlite3,contextlib,stat,re
from run_soak import live,save,now
def verify(folder):
    folder=Path(folder).resolve(strict=True)
    reg=json.loads((folder/'registry.json').read_text("utf8"))
    if not re.fullmatch("[0-9a-f]{20}",reg["channel"]) or Path(reg["temp"])!=folder or reg["test"]!="offline":
        raise ValueError("REGISTRY")
    if any(live(x) for x in [reg["parent"]]+reg["descendants"]):raise RuntimeError("Still running")
    dest=folder/"summary.json"
    summary=json.loads(dest.read_text("utf8")) if dest.is_file() else {}
    started=folder/'started.json'
    cleaned=0
    for sub in folder.glob("IPHealth-Offline-*"):
        if not started.exists() or json.loads(started.read_text("utf8"))["run"]!=reg["channel"]:raise ValueError("Unknown owner")
        if not re.fullmatch(r"IPHealth-Offline-[a-z0-9_]{8}",sub.name) or sub.resolve()!=sub or sub.stat().st_file_attributes&stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("No removable profile")
        allowed={'identity.bin','observations.db','settings.json','status.json','observations.db-journal'}
        paths=list(sub.iterdir())
        for path in paths:
            if path.name not in allowed or path.resolve()!=path or not path.is_file() or path.stat().st_file_attributes&stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("Inspect unknown items first")
        if json.loads((sub/'status.json').read_text("utf8"))['mode']!='offline':raise ValueError("Not an offline fixture")
        with contextlib.closing(sqlite3.connect((sub/"observations.db").as_uri()+"?mode=ro",uri=True)) as db:
            if db.execute("PRAGMA user_version").fetchone()[0]!=400:raise ValueError("Unknown DB")
        for path in paths:path.unlink()
        sub.rmdir()
        cleaned+=1
    result=dict(at=now(),result=summary.get('result','INTERRUPTED'),channel=reg["channel"],verified_processes=len(reg["descendants"])+1,remaining=0,cleaned=cleaned,
                leftover=len(list(folder.glob("IPHealth-Offline-*"))),finished=bool(summary.get('final')),ports="none opened by offline host")
    save(folder/"cleanup.json",result)
    return result
if __name__=='__main__':
    for path in sys.argv[1:]:print(verify(path))
