"""AGY 复现和负例。所有数据使用合成记录。"""

import sqlite3
import threading
import queue
from pathlib import Path
import pytest
import contract as c
import ledger as l
from test_contract import guard_sample, stamp, NOW, VECTORS
from test_database import A, B, S, T, DAY, db, identity, DDL, issue, observe, cleanup


def switch(db, key=B, previous=1, now_ms=70, confirmed=True, approved=None):
    return l.install_baseline(
        db,
        previous=previous,
        chosen=key,
        route_key=S,
        config_hash=A,
        approved_hash=B,
        port=10808,
        now_ms=now_ms,
        confirmed=confirmed,
        approved_keys=approved if approved is not None else [key],
    )


def same_record(db, subject, origin="MANUAL"):
    event = issue(db, subject=subject, origin=origin)
    if origin == "MANUAL":
        kind, result = ("REPUTATION", "ANONYMOUS") if subject == "SPUR" else ("REGION", "UNEXPECTED")
        db.execute(
            """INSERT INTO manual_review(at_ms,subject,scope_key,ip_key,binding,kind,result,incident_id)
             VALUES(8,?,?,?,'SAME',?,?,?)""",
            (subject, S, A, kind, result, event),
        )
    return event


def test_real_turnover_and_90_day_purge(db):
    records = [same_record(db, "SPUR"), same_record(db, "MUSE"), same_record(db, "ROUTE", "AUTO")]
    db.commit()
    assert switch(db) == 2
    assert db.execute("SELECT resolution,closed_ms FROM incident").fetchall() == [("SUPERSEDED", 70)] * 3
    assert db.execute("SELECT count(*) FROM manual_review").fetchone() == (2,)
    assert (
        sorted(
            r[0]
            for r in db.execute(
                "SELECT incident_id FROM activity WHERE kind='CLOSE' AND code='SUPERSEDED'"
            )
        )
        == records
    )
    cleanup(db, 90 * DAY + 70)
    assert db.execute("SELECT count(*) FROM incident").fetchone() == (3,)
    cleanup(db, 90 * DAY + 71)
    assert db.execute("SELECT count(*) FROM incident").fetchone() == (0,)
    assert db.execute("SELECT ip_key FROM ip_identity").fetchall() == [(B,)]


def test_no_overrelease(db):
    same = same_record(db, "MUSE")
    other = issue(db, scope=T, binding="OTHER")
    unknown = issue(db, scope=A, key=None)
    db.commit()
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "UPDATE incident SET resolution='SUPERSEDED',closed_ms=60 WHERE incident_id=?", (same,)
        )
    db.rollback()
    switch(db, key=A)
    assert db.execute("SELECT count(*) FROM incident WHERE closed_ms IS NULL").fetchone() == (3,)
    switch(db, previous=2, now_ms=100)
    assert {x[0] for x in db.execute("SELECT incident_id FROM incident WHERE closed_ms IS NULL")} == {
        other,
        unknown,
    }
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "UPDATE incident SET resolution='SUPERSEDED',closed_ms=100 WHERE incident_id=?", (other,)
        )
    db.rollback()
    switch(db, A, 3, 200)
    assert db.execute("SELECT resolution FROM incident WHERE incident_id=?", (same,)).fetchone() == (
        "SUPERSEDED",
    )


@pytest.mark.parametrize(
    "kwargs", [{"confirmed": False}, {"approved": [A]}, {"previous": 9}, {"now_ms": 4}]
)
def test_unconfirmed_switch_is_atomic(db, kwargs):
    same_record(db, "SPUR")
    db.commit()
    with pytest.raises((ValueError, sqlite3.IntegrityError)):
        switch(db, **kwargs)
    assert db.execute("SELECT ip_key FROM baseline WHERE retired_ms IS NULL").fetchall() == [(A,)]
    assert db.execute("SELECT closed_ms FROM incident").fetchall() == [(None,)]


def test_audit_failure_rolls_back(db):
    same_record(db, "MUSE")
    db.execute("""CREATE TRIGGER exception BEFORE INSERT ON activity WHEN NEW.kind='CLOSE'
        BEGIN SELECT RAISE(ABORT,'WRITE_FAILED'); END;""")
    db.commit()
    with pytest.raises(sqlite3.IntegrityError):
        switch(db)
    assert db.execute("SELECT ip_key FROM baseline WHERE retired_ms IS NULL").fetchall() == [(A,)]
    assert db.execute("SELECT closed_ms FROM incident").fetchall() == [(None,)]
    assert db.execute("SELECT count(*) FROM activity").fetchone() == (1,)


@pytest.mark.parametrize("provider", ["CF", "IPINFO_PUBLIC", "IPINFO_LITE"])
@pytest.mark.parametrize("country", ["US", "RU", "??", "XX", None])
def test_changed_keeps_evidence(db, provider, country):
    import json

    k = {"CF": "loc", "IPINFO_PUBLIC": "country", "IPINFO_LITE": "country_code"}[provider]
    fields = {"ip": c.B}
    if country is not None:
        fields[k] = country
    body = "\n".join(k + "=" + v for k, v in fields.items()) if provider == "CF" else json.dumps(fields)
    value = c.extract_geo(provider, body, c.A)
    valid = country if country in ("US", "RU") else None
    assert value == dict(kind="EXIT_CHANGED", seen_ip=c.B, country=valid)
    observe(db)
    observe(
        db, 2, B, source="CLOUDFLARE" if provider == "CF" else provider, country=valid, outcome="CHANGED"
    )
    assert db.execute("SELECT country FROM comparable_geo").fetchall() == [("US",)]
    assert db.execute("SELECT expected_alias,seen_alias,seen_country FROM changed_exit").fetchone() == (
        "IP-ABC1234",
        "IP-DEF5678",
        valid,
    )


@pytest.mark.parametrize(
    "patch",
    [
        {"key": A, "outcome": "CHANGED"},
        {"key": B, "outcome": "OK"},
        {"key": None, "outcome": "CHANGED"},
        {"key": B, "outcome": "TIMEOUT"},
    ],
)
def test_invalid_binding(db, patch):
    with pytest.raises(sqlite3.IntegrityError):
        observe(db, **patch)


def test_reopen_changed(tmp_path):
    path = tmp_path / "ledger.db"
    first = l.connect(path, DDL)
    identity(first, A, "IP-ABC1234")
    identity(first, B, "IP-DEF5678")
    switch(first, A, 0, 1)
    observe(first, 1, B, outcome="CHANGED")
    first.close()
    second = l.connect(path, DDL)
    assert second.execute("SELECT seen_alias,seen_country FROM changed_exit").fetchall() == [
        ("IP-DEF5678", "US")
    ]
    assert not second.execute("SELECT * FROM comparable_geo").fetchall()
    second.close()


@pytest.mark.parametrize(
    "old,n", [("PAUSED", 2), ("SECURITY_HOLD", 0), ("CLOCK_HOLD", 1), ("SERVER_HOLD", 1)]
)
@pytest.mark.parametrize("skip", sorted(c.NO_SAMPLE))
def test_recovery_never_resets_on_no_sample(old, n, skip):
    assert c.advance_limit(old, n, skip, manual=True, ready=True) == (old, n)


@pytest.mark.parametrize(
    "old,n", [("PAUSED", 2), ("SECURITY_HOLD", 0), ("CLOCK_HOLD", 1), ("SERVER_HOLD", 1)]
)
def test_only_qualified_attempt_recovers(old, n):
    assert c.advance_limit(old, n, "OK", manual=True, ready=False) == (old, n)
    assert c.advance_limit(old, n, "OK", manual=True) == (old, n)
    assert c.advance_limit(old, n, "TIMEOUT", manual=True, ready=True)[0] != "RUN"
    assert c.advance_limit(old, n, "OK", manual=True, ready=True) == ("RUN", 0)
    assert not c.may_probe(old, manual=True, ready=True, in_flight=True)
    assert not c.may_probe(old, manual=True, ready=False)
    if old != "SERVER_HOLD":
        assert c.advance_limit(old, n, "OK", ready=True) == (old, n)


@pytest.mark.parametrize("status", [300, 301, 302, 303, 307, 308, 399, 401, 403])
def test_first_response_pause(status):
    assert c.advance_limit("RUN", 0, c.response_outcome(status)) == ("SECURITY_HOLD", 0)


def test_challenge_clock_server_transitions():
    assert c.advance_limit("RUN", 0, c.response_outcome(200, challenged=True))[0] == "SECURITY_HOLD"
    assert c.response_outcome(200) == "CHECK_BODY"
    assert c.advance_limit("RUN", 0, "HTTP_429") == ("SERVER_HOLD", 1)
    assert c.advance_limit("SERVER_HOLD", 1, "OK", ready=True) == ("RUN", 0)
    assert c.advance_limit("SERVER_HOLD", 1, "HTTP_429", ready=True) == ("PAUSED", 2)
    assert c.advance_limit("RUN", 1, "CLOCK_JUMP") == ("CLOCK_HOLD", 1)
    assert c.advance_limit("SECURITY_HOLD", 0, "SERVER_WAIT") == ("SECURITY_HOLD", 0)
    assert c.advance_limit("PAUSED", 2, "TLS_INVALID") == ("SECURITY_HOLD", 2)


@pytest.mark.parametrize("other", [None, {}, {"updatedAt": "bad"}, {"updatedAt": stamp(3.1)}])
@pytest.mark.parametrize("override", [{"status": "blocked"}, {"networkPaused": True}])
def test_fresh_guard_veto(other, override):
    s, g, w, cfg = guard_sample()
    assert c.guard_report(s | override, other, w, cfg, NOW) == "CLOSED"
    assert c.guard_report(s | override, other, None, None, NOW, consistent=False) == "CLOSED"
    assert c.guard_report(s | override | dict(checkedAt=stamp(16)), other, None, None, NOW) == "UNKNOWN"


@pytest.mark.parametrize(
    "override", [{"permitsEnabled": False}, {"persistentVerified": False}, {"status": "closed"}]
)
def test_fresh_gate_veto(override):
    s, g, w, cfg = guard_sample()
    assert c.guard_report(None, g | override, None, None, NOW, consistent=False) == "CLOSED"
    assert c.guard_report(None, g | override | dict(updatedAt=stamp(4)), None, None, NOW) == "UNKNOWN"
    assert c.guard_report(None, None, None, None, NOW, identities="mismatch") == "CLOSED"


def test_clock_groups_are_not_names():
    assert c.public_clock_status(177, 190) == "YELLOW"
    assert c.clock_status([("CF", 177), ("IPINFO", 190)]) == "YELLOW"
    assert c.clock_status([("CF", 177), ("IPINFO", 190)], verified_groups={"CF", "IPINFO"}) == "YELLOW"
    assert (
        c.clock_status(
            [("verified-1", 177), ("verified-2", 190)], verified_groups={"verified-1", "verified-2"}
        )
        == "RED"
    )
    assert c.decide(VECTORS["base"] | dict(clock="RED")).route == "YELLOW"


def test_due_count_survives_topology():
    row = VECTORS["base"] | dict(v6="CANDIDATE")
    a = c.decide(row)
    b = c.decide(row | dict(due_items=["GOOGLE", "SPUR", "GOOGLE"]))
    assert a.topology == b.topology == "YELLOW" and a.environment == b.environment == "GREEN"
    assert (a.pending_reviews, b.pending_reviews) == (0, 2) and a.tray == b.tray == "GREEN"


def test_reminder_cycle(tmp_path):
    items = [
        dict(days=7, id="SPUR", started_ms=0),
        dict(days=14, id="GOOGLE", started_ms=0),
        dict(days=0, id="MUSE", started_ms=0),
    ]
    assert not l.due_items(items, 7 * DAY - 1)
    assert l.due_items(items, 7 * DAY) == {"SPUR": 7 * DAY}
    assert len(l.due_items(items, 14 * DAY)) == 2
    items[0]["last_valid_ms"] = 14 * DAY
    assert l.due_items(items, 14 * DAY) == {"GOOGLE": 14 * DAY}
    first = l.connect(tmp_path / "notice.db", DDL)
    assert l.claim_notice(first, "REVIEW_DUE", A, 7 * DAY)
    first.close()
    second = l.connect(tmp_path / "notice.db", DDL)
    assert not l.claim_notice(second, "REVIEW_DUE", A, 7 * DAY + 1)
    assert l.claim_notice(second, "REVIEW_DUE", B, 21 * DAY)
    second.close()


def test_db_thread_queue():
    worker = l.LedgerWorker(":memory:", DDL, capacity=1)
    worker.ready.result(timeout=5)
    started = threading.Event()
    resume = threading.Event()

    def hold(db):
        started.set()
        resume.wait(3)
        return threading.get_ident()

    task = worker.submit(hold)
    assert started.wait(2)
    task2 = worker.submit(lambda db: threading.get_ident())
    with pytest.raises(queue.Full):
        worker.submit(hold)
    resume.set()
    assert task.result(3) == task2.result(3) != threading.get_ident()
    with pytest.raises(RuntimeError):
        worker.submit(lambda db: db.execute("SELECT 1")).result(3)
    assert worker.submit(lambda db: db.execute("SELECT 1").fetchone()[0]).result(3) == 1
    worker.shutdown().result(3)
    with pytest.raises(RuntimeError):
        worker.submit(hold)
