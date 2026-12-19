"""Admission, rate limits and circuit breakers, all on the database writer."""

from __future__ import annotations

from contract import advance_limit, may_probe
from ledger import DAY_MS, write_tx
from sources import BUCKET, BUCKETS

HOLD = {"PAUSED", "CLOCK_HOLD", "SECURITY_HOLD"}
TRANSIENT = {"TIMEOUT","CONNECT","DNS","REFUSED","PROXY_REFUSED"}
CAP = {"CF": 72, "IPINFO": 72, "PROXY_V6": 4,"REPUTATION":1}


def record(db, at, kind, code, incident=None, user=False):
    db.execute(
        "INSERT INTO activity(at_ms,incident_id,kind,actor,code) VALUES(?,?,?,?,?)",
        (at, incident, kind, "USER" if user else "SYSTEM", code),
    )


def init(db):
    with write_tx(db):
        db.execute("""CREATE TABLE IF NOT EXISTS bucket_detail(
            bucket TEXT PRIMARY KEY REFERENCES source_limit, reason TEXT NOT NULL,
            clock_hold INTEGER NOT NULL CHECK(clock_hold IN (0,1)), max_delay INTEGER NOT NULL) STRICT""")
        for bucket in BUCKETS:
            gap = 86400 if bucket=="REPUTATION" else 21600 if bucket == "PROXY_V6" else 300
            db.execute(
                "INSERT INTO source_limit VALUES(?,0,?,NULL,0,'RUN') ON CONFLICT DO NOTHING",
                (bucket, gap),
            )
            db.execute("INSERT OR IGNORE INTO source_extra(bucket) VALUES(?)",(bucket,))
            db.execute(
                "INSERT INTO bucket_detail VALUES(?,'NONE',0,0) ON CONFLICT DO NOTHING", (bucket,)
            )


def state(db, bucket):
    row = db.execute(
        """SELECT last_attempt_ms,min_gap_seconds,server_until_ms,failures,state,reason,
           clock_hold,max_delay FROM source_limit JOIN bucket_detail USING(bucket) WHERE bucket=?""",
        (bucket,),
    ).fetchone()
    if not row:
        raise ValueError("BUCKET")
    extra=db.execute("SELECT retry_n,retry_at,jump_id FROM source_extra WHERE bucket=?",(bucket,)).fetchone()
    return dict(zip(("last","gap","server","failures","state","reason","clock","max_delay","retry_n","retry_at","jump_id"),tuple(row)+tuple(extra or (0,0,0))))


def check(db, bucket, at, cfg, manual=False, mono_deadline=0):
    s = state(db, bucket)
    count, first = db.execute(
        "SELECT count(*),min(at_ms) FROM request_budget WHERE bucket=? AND at_ms>?",
        (bucket, at - DAY_MS),
    ).fetchone()
    if count > CAP[bucket] or (s["last"] and s["last"] > at + 5000):
        s["clock"] = 1
    gap = max(s["gap"], 86400 if bucket=="REPUTATION" else 21600 if bucket == "PROXY_V6" else cfg["sources"]["manual_min_s"])
    release = first + DAY_MS if count >= CAP[bucket] else 0
    earliest = max(s["last"] + gap * 1000 if s["last"] else 0, s["server"] or 0, release, mono_deadline, s['retry_at'] or 0)
    ready = (not s["clock"] or manual) and at >= earliest
    return dict(
        s,
        next=earliest,
        count=count,
        cap=CAP[bucket],
        blocked=bool(s["clock"] or s["state"] in HOLD),
        allowed=may_probe(s["state"], manual=manual, ready=ready),
        gap=gap,
        budget_at=release,
    )


def overview(db, at, cfg, deadlines=None):
    return {k: check(db, k, at, cfg, mono_deadline=(deadlines or {}).get(k, 0)) for k in BUCKETS}


def reserve(db, req, at, cfg, *, trial=False, deadline=0):
    bucket = BUCKET[req["source"]]
    with write_tx(db):
        active = db.execute(
            "SELECT revision,ip_key,route_key FROM baseline WHERE retired_ms IS NULL"
        ).fetchone()
        if not active or tuple(active) != (req["revision"], req["ip_key"], req["route_key"]):
            return False
        status = check(db, bucket, at, cfg, trial, deadline)
        if not status["allowed"]:
            return False
        db.execute(
            "UPDATE source_limit SET last_attempt_ms=?,min_gap_seconds=? WHERE bucket=?",
            (at, 86400 if bucket=="REPUTATION" else 21600 if bucket == "PROXY_V6" else cfg["sources"]["manual_min_s"], bucket),
        )
        db.execute("INSERT INTO request_budget VALUES(?,?,?)", (req["request_id"], bucket, at))
        return True


def apply(db, sample, at, *, stale=False):
    """Must run inside a write transaction. Delayed results may extend a server wait only."""
    bucket = BUCKET[sample["source"]]
    old = state(db, bucket)
    server = max(old["server"] or 0, sample.get("server") or 0)
    if stale and server == (old["server"] or 0):
        return None
    reason = sample["kind"] if not stale else old["reason"]
    was = old["state"]
    new, n = (
        (was, old["failures"])
        if stale
        else advance_limit(was, old["failures"], reason, manual=bool(sample.get("trial")), ready=True)
    )
    # An authorized retry can establish transport recovery while also
    # reporting a changed address. Only an expired, recognized transient
    # backoff qualifies. Keep EXIT_CHANGED intact for alarms and history.
    if (not stale and reason == "EXIT_CHANGED" and bucket in {"CF","IPINFO"}
            and was == "PAUSED" and old["reason"] in TRANSIENT
            and sample.get("trial") is True and old["retry_n"] in (1,2,3)
            and 0 < old["retry_at"] <= at and server <= at and not old["clock"]):
        new, n = "RUN", 0
    clock = bool(old["clock"])
    delay = max(0, server - at)
    if delay > 7 * DAY_MS:
        clock = True
        if new in ("RUN", "SERVER_HOLD"):
            new = "CLOCK_HOLD"
    elif not stale and sample.get("trial") and reason == "OK":
        clock = False
    db.execute(
        "UPDATE source_limit SET server_until_ms=?,failures=?,state=? WHERE bucket=?",
        (server or None, n, new, bucket),
    )
    db.execute(
        "UPDATE bucket_detail SET reason=?,clock_hold=?,max_delay=? WHERE bucket=?",
        (reason, int(clock), delay, bucket),
    )
    if not stale:
        if new=="PAUSED" and reason in TRANSIENT and (was!="PAUSED" or old["retry_n"]>0):
            ntry=min(3,old["retry_n"]+1)
            db.execute("UPDATE source_extra SET retry_n=?,retry_at=? WHERE bucket=?",(ntry,at+(900,1800,3600)[ntry-1]*1000,bucket))
        else:
            db.execute("UPDATE source_extra SET retry_n=0,retry_at=0 WHERE bucket=?",(bucket,))
    if was != new:
        record(db, at, "CIRCUIT_RESUME" if new == "RUN" else "CIRCUIT_OPEN", bucket + "_" + new)
        return bucket, new, reason


def clock_hold(db, at):
    with write_tx(db):
        for bucket in BUCKETS:
            s = state(db, bucket)
            new, _ = advance_limit(s["state"], s["failures"], "CLOCK_JUMP")
            db.execute("UPDATE source_limit SET state=? WHERE bucket=?", (new, bucket))
            if not s["clock"] and s["state"]=="RUN" and s["max_delay"]<=7*DAY_MS:
                db.execute("UPDATE source_extra SET jump_id=? WHERE bucket=?",(at,bucket))
            db.execute("UPDATE bucket_detail SET clock_hold=1 WHERE bucket=?", (bucket,))
        record(db, at, "CLOCK_JUMP", "CLOCK_JUMP")


def stale_result(db, sample, at):
    if sample.get("server"):
        with write_tx(db):
            apply(db, sample, at, stale=True)
