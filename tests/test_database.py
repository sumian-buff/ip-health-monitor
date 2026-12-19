"""SQLite contract tests. Synthetic bytes stand in for ciphertext. No actual DPAPI call."""

from pathlib import Path
import sqlite3
import pytest

HERE = Path(__file__).resolve().parent.parent
A = b"A" * 32
B = b"B" * 32
S = b"S" * 32
T = b"T" * 32
DDL = (HERE / "schema.sql").read_text(encoding="utf8")
DAY = 86400000


def identity(conn, key, code):
    conn.execute("INSERT INTO ip_identity VALUES(?,4,?,?,0,0)", (key, b"test-only" * 10, code))


def baseline(conn, revision, key):
    conn.execute(
        "INSERT INTO baseline VALUES (?,?,?,?,?,10808,'US',NULL,?,NULL)",
        (revision, key, S, A, B, revision),
    )


def observe(db, index=1, key=A, source="CLOUDFLARE", country="US", when=3, outcome="OK", batch=None):
    db.execute(
        """INSERT INTO observation(revision,epoch,sample_id,batch_id,captured_ms,source,outcome,ip_key,country,http_status)
    VALUES(1,?,?,?,?,?,?,?,?,200)""",
        (
            bytes(16),
            index.to_bytes(16, "big"),
            (batch or index).to_bytes(16, "big"),
            when,
            source,
            outcome,
            key,
            country,
        ),
    )


def issue(db, scope=S, key=A, origin="MANUAL", subject="MUSE", when=7, binding=None):
    bind = binding or ("SAME" if key else "UNKNOWN")
    return db.execute(
        """INSERT INTO incident(scope_key,ip_key,subject,origin,reason,severity,opened_ms,last_seen_ms,binding)
        VALUES(?,?,?,?,'SITE_REGION','YELLOW',?,?,?)""",
        (scope, key, subject, origin, when, when, bind),
    ).lastrowid


def review(db, i, result, binding="SAME", key=A, scope=S, when=70):
    db.execute(
        """INSERT INTO manual_review(at_ms,subject,scope_key,ip_key,binding,kind,result,incident_id)
    VALUES(?,'MUSE',?,?,?,'RESOLUTION',?,?)""",
        (when, scope, key, binding, result, i),
    )


def close(db, i, result, when=70):
    db.execute("UPDATE incident SET resolution=?,closed_ms=? WHERE incident_id=?", (result, when, i))


def cleanup(db, now):
    sql = (HERE / "retention.sql").read_text(encoding="utf8")
    statements = "\n".join(l for l in sql.splitlines() if not l.strip().startswith("--")).split(";")
    db.commit()
    db.execute("BEGIN IMMEDIATE")
    try:
        for stmt in statements:
            if stmt.strip():
                db.execute(stmt, {"now_ms": now})
        db.commit()
    except Exception:
        db.rollback()
        raise


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    conn.executescript(DDL)
    identity(conn, A, "IP-ABC1234")
    identity(conn, B, "IP-DEF5678")
    baseline(conn, 1, A)
    conn.commit()
    yield conn
    assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert not conn.execute("PRAGMA foreign_key_check").fetchall()
    conn.close()


def test_identity(db):
    assert db.execute("PRAGMA application_id").fetchone()[0] == 0x49504733
    assert db.execute("PRAGMA user_version").fetchone()[0] == 400
    assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert not db.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND sql NOT LIKE '%STRICT'"
    ).fetchall()
    with pytest.raises(sqlite3.IntegrityError):
        identity(db, b"x", "IP-III9999")
    with pytest.raises(sqlite3.IntegrityError):
        identity(db, T, "192.0.2.10")


def test_history_only_same_ip(db):
    observe(db)
    observe(db, 2, A, country="RU")
    observe(db, 3, B, country="RU", outcome="CHANGED")
    observe(db, 4, A, country=None, outcome="HTTP_429")
    assert db.execute("SELECT country FROM comparable_geo ORDER BY observation_id").fetchall() == [
        ("US",),
        ("RU",),
    ]
    assert db.execute("SELECT COUNT(*) FROM observation").fetchone() == (4,)


def test_independence(db):
    observe(db)
    observe(db, 2, source="IPINFO_LITE")
    observe(db, 3, source="IPINFO_PUBLIC")
    observe(db, 4)
    assert db.execute("SELECT COUNT(DISTINCT provider) FROM comparable_geo").fetchone() == (2,)


def test_prohibit_silent_repin(db):
    with pytest.raises(sqlite3.IntegrityError):
        baseline(db, 2, B)
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("UPDATE baseline SET ip_key=? WHERE revision=1", (B,))
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("DELETE FROM baseline")
    db.execute("UPDATE baseline SET retired_ms=2 WHERE revision=1")
    baseline(db, 2, B)
    assert db.execute("SELECT revision FROM baseline WHERE retired_ms IS NULL").fetchall() == [(2,)]


@pytest.mark.parametrize(
    "patch",
    [
        {"outcome": "TIMEOUT"},
        {"key": None},
        {"source": "LOCAL"},
        {"country": "ZZ"},
        {"country": "Ru"},
        {"country": None},
        {"key": T},
        {"source": "UNSAFE"},
    ],
)
def test_bad_observation(db, patch):
    with pytest.raises(sqlite3.IntegrityError):
        observe(db, **patch)


def test_duplicate_rejected(db):
    observe(db)
    with pytest.raises(sqlite3.IntegrityError):
        observe(db)
    with pytest.raises(sqlite3.IntegrityError):
        observe(db, index=2, batch=1)


def test_ack_preserves_incident(db):
    i = issue(db)
    db.execute("UPDATE incident SET ack_ms=10 WHERE incident_id=?", (i,))
    assert db.execute("SELECT closed_ms FROM incident").fetchone() == (None,)
    with pytest.raises(sqlite3.IntegrityError):
        issue(db)
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("DELETE FROM incident")
    assert issue(db, scope=T) != i


@pytest.mark.parametrize(
    "action,binding,old,new",
    [
        ("RECOVERED", "SAME", A, A),
        ("OTHER_ROUTE", "OTHER", A, B),
        ("FALSE_POSITIVE", "UNKNOWN", A, None),
        ("RECOVERED", "UNKNOWN", None, None),
        ("OTHER_ROUTE", "OTHER", None, B),
    ],
)
def test_manual_resolve_and_recur(db, action, binding, old, new):
    i = issue(db, key=old)
    review(db, i, action, binding, new)
    close(db, i, action)
    assert db.execute("SELECT resolution FROM incident WHERE incident_id=?", (i,)).fetchone() == (
        action,
    )
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("UPDATE incident SET closed_ms=NULL,resolution=NULL WHERE incident_id=?", (i,))
    assert issue(db, key=old, when=80) != i


def test_cross_route_and_cross_origin(db):
    i = issue(db)
    with pytest.raises(sqlite3.IntegrityError):
        review(db, i, "RECOVERED", scope=T)
    with pytest.raises(sqlite3.IntegrityError):
        close(db, i, "RECOVERED")
    review(db, i, "RECOVERED", key=B)
    with pytest.raises(sqlite3.IntegrityError):
        close(db, i, "RECOVERED")
    j = issue(db, origin="AUTO")
    with pytest.raises(sqlite3.IntegrityError):
        review(db, j, "FALSE_POSITIVE")
    with pytest.raises(sqlite3.IntegrityError):
        close(db, j, "FALSE_POSITIVE")


def test_unrelated_closure_impossible(db):
    i = issue(db)
    review(db, i, "OTHER_ROUTE", "OTHER", A)
    with pytest.raises(sqlite3.IntegrityError):
        close(db, i, "OTHER_ROUTE")


def test_cleanup_preserves_active(db):
    i = issue(db)
    j = issue(db, scope=T)
    review(db, j, "RECOVERED", scope=T)
    close(db, j, "RECOVERED")
    observe(db, when=99)
    observe(db, 2, when=100)
    db.execute("INSERT INTO source_limit VALUES ('IPINFO',20,300,9999999999,2,'PAUSED')")
    db.execute("INSERT INTO request_budget VALUES (?, 'IPINFO',30)", (bytes(16),))
    cleanup(db, 90 * DAY + 100)
    assert db.execute("SELECT captured_ms FROM observation").fetchall() == [(100,)]
    assert db.execute("SELECT incident_id FROM incident").fetchall() == [(i,)]
    assert db.execute("SELECT count(*) FROM manual_review").fetchone() == (0,)
    assert db.execute("SELECT ip_key FROM ip_identity").fetchall() == [(A,)]
    assert db.execute("SELECT state FROM source_limit").fetchone() == ("PAUSED",)
    assert not db.execute("SELECT * FROM request_budget").fetchall()


def test_rollback_retains_approval(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("UPDATE baseline SET retired_ms=8")
        baseline(db, 2, T)  # 无此 IP，必须回滚整笔事务
    except sqlite3.IntegrityError:
        db.rollback()
    assert db.execute("SELECT revision FROM baseline WHERE retired_ms IS NULL").fetchall() == [(1,)]


def test_limits(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO source_limit VALUES ('IPINFO',0,300,NULL,2,'RUN')")
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO source_limit VALUES ('IPINFO',0,299,NULL,0,'RUN')")


def snapshot(db, route, guard, site, env, tray, stamp=1, topology="GREEN", pending=0):
    db.execute(
        """INSERT INTO decision_snapshot(at_ms,revision,epoch,policy,route,guard,site,environment,tray,reason_codes,topology,pending_reviews)
    VALUES(?,1,?,'3.1',?,?,?,?,?,'SAMPLE',?,?)""",
        (stamp, bytes(16), route, guard, site, env, tray, topology, pending),
    )


def test_snapshot_truth_table(db):
    from itertools import product

    colors = ("RED", "YELLOW", "GRAY", "GREEN")
    for route, guard, site, env in product(
        colors, ("GRAY", "GREEN", "RED"), ("YELLOW", "RED", "GRAY"), colors
    ):
        actual = []
        for tray in colors:
            try:
                snapshot(db, route, guard, site, env, tray)
                actual.append(tray)
            except sqlite3.IntegrityError:
                pass
        flags = [route, guard]
        if site != "GRAY":
            flags.append(site)
        if env == "RED":
            flags.append(env)
        assert actual == [next(color for color in colors if color in flags)]
    assert db.execute("SELECT COUNT(*) FROM decision_snapshot").fetchone() == (144,)


def test_scenario_persistence(db):
    import json

    cases = json.loads((HERE / "scenarios.json").read_text(encoding="utf8"))["cases"]
    for i, case in enumerate(cases):
        e = case["expected"]
        snapshot(
            db,
            e["route"],
            e["guard"],
            e["site"],
            e["environment"],
            e["tray"],
            i,
            e["topology"],
            e["pending_reviews"],
        )
    cleanup(db, 90 * DAY + len(cases) - 1)
    assert db.execute("SELECT at_ms FROM decision_snapshot").fetchall() == [(len(cases) - 1,)]


def test_custom_review_key(db):
    with pytest.raises(sqlite3.IntegrityError):
        issue(db, subject="OTHER")
    key = "local_0123456789abcdef"
    db.execute(
        """INSERT INTO incident(scope_key,subject,custom_site,origin,reason,severity,opened_ms,last_seen_ms,binding)
        VALUES(?,'OTHER',?,'MANUAL','SITE_REGION','YELLOW',1,1,'UNKNOWN')""",
        (S, key),
    )
    assert db.execute("SELECT custom_site FROM incident").fetchone() == (key,)
