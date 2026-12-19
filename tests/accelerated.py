"""V27/V28 deterministic wall-clock-independent decisions plus real local response timing.
The clock offsets below belong to Harness only. Never used for the 24-hour gate.
"""
from __future__ import annotations
import argparse
from collections import Counter
import contextlib
import json
from pathlib import Path
import secrets
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(1,str(Path(__file__).resolve().parents[1]))
from frozen_source import activate


def measured(root):
    from fakes import FakeHost
    from monitor import Monitor
    host = FakeHost(root)
    app = Monitor(root,host)
    def until(fn, timeout):
        end = time.monotonic() + timeout
        while not fn():
            if time.monotonic() >= end:
                raise TimeoutError("State transition")
            time.sleep(.005)
    def color(which):
        return app.latest.get("colors",{}).get(which)
    readings = []
    app.start()
    try:
        until(lambda:bool(app.latest), 4)
        app.stable_at = 0
        app.wake.set()
        until(lambda:color("route")=="GREEN", 5)
        if len(host.requests)!=2:
            raise ValueError("Startup frequency")
        for i in range(5):
            # Trigger a plausible burst of tray refresh actions. The mock guard is closed just
            # after a completed read to measure a full poll, with the real monotonic clock.
            until(lambda:app.next_guard-time.monotonic()>.93, 3)
            start=time.perf_counter()
            host.mode="CLOSED"
            if i%2:
                for _ in range(24):
                    app.post("refresh")
            until(lambda:color("guard")=="RED", 3)
            readings.append(dict(burst=bool(i%2),ms=round(1000*(time.perf_counter()-start),1)))
            host.mode="OK"
            until(lambda:color("guard")=="GREEN", 4)
        start=time.perf_counter()
        epoch=app.epoch
        for _ in range(32):
            app.post("network")
        until(lambda:app.epoch!=epoch and color("route")=="GRAY", 3)
        net=round(1000*(time.perf_counter()-start),1)
        if app.errors or len(host.requests)!=2:
            raise ValueError("Unexpected request or runtime error")
    finally:
        app.post("stop")
        app.join(10)
        if app.is_alive():
            raise ValueError("Worker did not stop")
    return dict(guard=readings,network_ms=net,errors=app.errors,requests=len(host.requests),
                network_burst=32,refresh_burst=24,rate_limited=True)


def matrix(root):
    from conftest import Harness, ALT
    from incidents import active
    from limits import state, check
    import upgrade
    result={}
    cases = {
        "one_region":("RU","US","YELLOW"),
        "both_regions":("RU","RU","RED"),
        "split_regions":("DE","RU","RED"),
        "different_address":(dict(kind="EXIT_CHANGED",seen_ip=ALT,country="US"),"US","RED"),
        "new_address_ru":(dict(kind="EXIT_CHANGED",seen_ip=ALT,country="RU"),"US","RED"),
        "source_timeout":("TIMEOUT","US","GRAY"),
        "clock":(dict(kind="OK",country="US",delta=30001),"US","YELLOW"),
    }
    for case,(left,right,want) in cases.items():
        h=Harness(root/case)
        # Use an exact integral origin for the 300s boundary. Fractional boot
        # times can lose a few picoseconds crossing a binary exponent.
        # Only applies to the decision matrix. The production clock is untouched.
        h.t = float(int(h.t))
        try:
            acquired=h.pair("US","US").tray
            h.step(2700)
            alarm=h.pair(left,right).tray
            if acquired!="GREEN" or alarm!=want:
                raise ValueError((case,acquired,alarm))
            issues={i["reason"] for i in active(h.db)}
            if "address" in case and issues!={"EXIT_CHANGED"}:
                raise ValueError((case,issues))
            h.step(301)
            after=h.pair("US","US").tray
            h.step(300)
            close=h.pair("US","US").tray
            if close!="GREEN" or active(h.db):
                raise ValueError((case,after,close))
            upgrade.check(h.db)
            result[case]=[acquired,alarm,after,close]
        finally:h.db.close()
    h=Harness(root/"retry")
    try:
        h.sample("CLOUDFLARE","TIMEOUT")
        h.step(300)
        h.sample("CLOUDFLARE","TIMEOUT")
        row=state(h.db,"CF")
        retry=row["retry_at"]
        if row["state"]!="PAUSED" or retry!=h.at+900000:
            raise ValueError("retry window")
        if check(h.db,"CF",retry-1,h.cfg,True)["allowed"]:
            raise ValueError("retry too early")
        h.step(900)
        h.sample("CLOUDFLARE","US",trial=True)
        if state(h.db,"CF")["state"]!="RUN":
            raise ValueError("not restored")
        h.step(301)
        h.sample("CLOUDFLARE","TLS_INVALID")
        h.step(8*86400)
        if state(h.db,"CF")["state"]!="SECURITY_HOLD" or check(h.db,"CF",h.at,h.cfg)["allowed"]:
            raise ValueError("security hold")
        upgrade.check(h.db)
        result["retry"]={"rejected_before":900,"restored_at":900,"security_hold_days":8}
    finally:h.db.close()
    h=Harness(root/"31days")
    try:
        colors=Counter()
        for i in range(31*32):
            h.step(2700)
            left, right = ("RU","US") if i%32==8 else ("RU","DE") if i%32==20 else ("US","US")
            colors[h.pair(left,right).tray]+=1
        if active(h.db) or set(colors)!={"GREEN","YELLOW","RED"}:
            raise ValueError("daily repeat")
        upgrade.check(h.db)
        result["month"] = dict(days=31,batches=31*32,colors=dict(colors),
            records=h.db.execute("SELECT count(*) FROM observation").fetchone()[0],
            closed=h.db.execute("SELECT count(*) FROM incident WHERE closed_ms IS NOT NULL").fetchone()[0])
    finally:h.db.close()
    return result


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--build",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    args=parser.parse_args()
    mark,finder=activate(args.build)
    start=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="ipg-sim-",dir=args.out.parent) as tmp:
        root=Path(tmp)
        report=dict(candidate=mark, matrix=matrix(root), local_response=measured(root/"alarm"),
                    accelerated=True, used_network=False, elapsed=round(time.perf_counter()-start,3))
    report["temp_remaining"]=root.exists()
    report["modules"]=sorted(finder.loaded)
    with args.out.open("x",encoding="utf8") as f:
        json.dump(report,f,indent=2)
    print(report)
