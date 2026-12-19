"""Long-running offline integration harness. No real proxy, guard, production profile or website."""

import argparse
import json
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(1,str(Path(__file__).resolve().parents[1]))
import os,contextlib,datetime
import frozen_source
candidate=None
if "--worker" in sys.argv:
    if not os.environ.get("IP_HEALTH_SOAK_CHANNEL"):raise SystemExit(2)
    candidate,finder=frozen_source.activate(Path(sys.argv[sys.argv.index("--build")+1]))
import psutil
from fakes import FakeHost
from monitor import Monitor as Engine
import localdata as ld


class IntermittentHost(FakeHost):
    """Delay a heartbeat between the two sources on alternating rounds."""

    pause_until = 0
    pauses = 0
    firsts = 0

    def read(self):
        g = super().read()
        if g["report"] == "REPORTED" and time.monotonic() < self.pause_until:
            g["report"] = "UNKNOWN"
        return g

    def send(self, request, *args):
        if time.monotonic() < self.pause_until:
            raise AssertionError("unexpected request during a missing report")
        result = super().send(request, *args)
        if request["source"] == "CLOUDFLARE":
            self.firsts += 1
            if self.firsts % 2:
                self.pauses += 1
                self.pause_until = time.monotonic() + 2.3
        return result


def run(seconds, out, cancel=None):
    def inject(elapsed, previous):
        host.mode = "CLOSED" if 400 <= elapsed < 412 else "UNKNOWN" if 690 <= elapsed < 700 else "OK"
        host.online = not 1400 <= elapsed < 1420
        host.location = (
            ["RU", "US"]
            if 3400 <= elapsed < 6300
            else ["RU", "RU"]
            if 6300 <= elapsed < 9400
            else ["EXIT_CHANGED", "US"]
            if 18400 <= elapsed < 21200
            else ["US", "US"]
        )
        for point, kind in [
            (130, "duplicate"),
            (1120, "resume"),
            (3620, "network"),
            (6700, "network"),
            (9800, "resume"),
            (18500, "network"),
            (21500, "resume"),
            (30500, "resume"),
            (39500, "network"),
            (53000, "resume"),
            (66800, "network"),
        ]:
            if previous < point <= elapsed:
                if kind == "duplicate":
                    engine.watch.event.set()
                else:
                    engine.post(kind)

    with (
        tempfile.TemporaryDirectory(prefix="IPHealth-Offline-",dir=out.parent) as temp,
        out.open("x", encoding="utf8") as log,
    ):
        root = Path(temp)
        host = IntermittentHost(root)
        engine = Engine(root, host)
        proc = psutil.Process()
        start = time.monotonic()
        last = -1
        notices=0
        import collections
        colors=collections.Counter()
        transitions=[]
        max_gap=0
        previous_heartbeat=start
        stopped=False
        with (out.parent/"started.json").open("x",encoding="utf8") as f:
            print(json.dumps(dict(pid=os.getpid(),parent=os.getppid(),at=ld.now(),started_mono=start,
                     planned=seconds,hashes=candidate,born=proc.create_time(),mode="offline",run=os.environ.get("IP_HEALTH_SOAK_CHANNEL"))),file=f)
        engine.start()
        try:
            while time.monotonic() - start < seconds:
                elapsed = time.monotonic() - start
                if cancel and cancel.exists():
                    stopped=True
                    break
                if not engine.is_alive():
                    raise RuntimeError("Engine stopped")
                inject(elapsed, last)
                while not engine.events.empty():
                    kind, details = engine.events.get_nowait()
                    if kind == "notice":
                        notices += 1
                    if kind == "test_error":
                        raise details["exc"]
                state=engine.latest.get("colors",{}).get("tray","BOOT")
                if not transitions or transitions[-1][1]!=state:
                    transitions.append([round(elapsed,3),state])
                colors[state]+=1
                if int(elapsed / 60) > int(last // 60):
                    max_gap=max(max_gap,time.monotonic()-previous_heartbeat)
                    previous_heartbeat=time.monotonic()
                    cpu=proc.cpu_times()
                    log.write(
                        json.dumps(
                            dict(
                                at=ld.now(),
                                elapsed=round(elapsed),
                                threads=proc.num_threads(),
                                handles=proc.num_handles(),
                                rss=proc.memory_info().rss,
                                notices=notices,
                                cpu=round(cpu.user+cpu.system,4),
                                loops=engine.loop_count,
                                errors=engine.errors,
                                attempts=engine.attempts,
                                calls=len(host.requests),
                                pauses=host.pauses,
                                tray=engine.latest.get("colors", {}).get("tray"),
                                queue=engine.inbox.qsize(),
                            )
                        )
                        + "\n"
                    )
                    log.flush()
                last = elapsed
                time.sleep(max(0, min(1.5, seconds - elapsed)))
        finally:
            engine.post("stop")
            engine.join(12)
        assert not engine.is_alive() and not engine.errors
        assert len(host.requests) == engine.attempts
        with sqlite3.connect((root / "observations.db").as_uri() + "?mode=ro", uri=True) as db:
            assert db.execute("pragma integrity_check").fetchone()[0] == "ok"
            assert not db.execute("pragma foreign_key_check").fetchall()
            rows = db.execute(
                """select count(*),count(distinct source),count(distinct epoch)
                from observation group by batch_id"""
            ).fetchall()
            assert all(row[0] == row[1] and row[2] == 1 for row in rows)
            paired = sum(row[0] == 2 for row in rows)
            count = sum(row[0] for row in rows)
            ok_count=db.execute("select count(*) from observation where outcome='OK'").fetchone()[0]
            changes=db.execute("select reason,count(*),sum(closed_ms IS NOT NULL) from incident group by reason").fetchall()
            budgets=db.execute("select count(*) from request_budget").fetchone()[0]
        db.close()
        elapsed=time.monotonic()-start
        max_gap=max(max_gap,time.monotonic()-previous_heartbeat)
        if candidate:
            assert {"monitor","contract","engine","judgement","limits","repository","sources","localdata"}.issubset(finder.loaded)
        result=dict(event="final",elapsed=round(elapsed,3),planned=seconds,at=ld.now(),interrupted=stopped,
                    errors=engine.errors,attempts=engine.attempts,calls=len(host.requests),observations=count,successes=ok_count,
                    notices=notices,batches=len(rows),complete=paired,pauses=host.pauses,colors=dict(colors),budgets=budgets,
                    incidents=changes,transitions=transitions,max_gap=round(max_gap,2),integrity="ok",threads=proc.num_threads(),
                    handles=proc.num_handles(),candidate=candidate,binary_modules=sorted(finder.loaded) if candidate else [])
        log.write(json.dumps(result)+"\n")
        log.flush()
        os.fsync(log.fileno())
        print(
            f"Finished {round(time.monotonic() - start)} s, {len(host.requests)} synthetic requests, "
            f"{notices} notices, {count} observations, {paired}/{len(rows)} complete batches, "
            f"{host.pauses} inter-source guard gaps, integrity ok"
        )


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--seconds", type=int, default=86400)
    cli.add_argument("--output", type=Path, default=Path("offline-soak.jsonl"))
    cli.add_argument("--worker",action="store_true")
    cli.add_argument("--build")
    cli.add_argument("--failure",default="none")
    opts = cli.parse_args()
    if opts.failure=="error":raise RuntimeError("Synthetic child failure")
    if opts.failure=="blocked":time.sleep(120)
    run(opts.seconds,opts.output.resolve(),opts.output.resolve().parent/"cancel" if opts.worker else None)
