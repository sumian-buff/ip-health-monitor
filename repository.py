"""Durable baseline, authorised preferences, bounded history and masked exports."""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import secrets
import sqlite3
from pathlib import Path

import contract
import guard
import ledger
import limits
from localdata import (
    ASSET,
    alias,
    canonical,
    masked,
    protect,
    reveal,
)


def clean(db, at):
    retention = (ASSET / "retention.sql").read_text("utf-8")
    with ledger.write_tx(db):
        for sql in retention.split(";"):
            if sql.strip():
                db.execute(sql, {"now_ms": at})


def verify(db):
    info = db.execute("PRAGMA quick_check").fetchone()
    if info[0] != "ok" or db.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("DATABASE_INTEGRITY")


def prepare(db, local, at):
    verify(db)
    db.row_factory = sqlite3.Row
    with ledger.write_tx(db):
        db.execute("""CREATE TABLE IF NOT EXISTS preferences(
            id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL REFERENCES baseline,
            hash BLOB NOT NULL CHECK(length(hash)=32),payload BLOB NOT NULL,accepted_ms INTEGER NOT NULL) STRICT""")
        db.execute("""CREATE TABLE IF NOT EXISTS site_enrolled(
            sid TEXT PRIMARY KEY, since_ms INTEGER NOT NULL, removed_ms INTEGER) STRICT""")
    limits.init(db)
    pin, cfg = load(db, local)
    stamp = db.execute("""SELECT max(at_ms) FROM (SELECT max(at_ms) AS at_ms FROM activity
            UNION ALL SELECT max(at_ms) FROM request_budget UNION ALL SELECT max(at_ms) FROM decision_snapshot)""").fetchone()[
        0
    ]
    rollback = bool(stamp and at < stamp - 5000)
    if rollback:
        limits.clock_hold(db, at)
    else:
        clean(db, at)
    return pin, cfg, rollback


def current(db):
    return db.execute("""SELECT b.*,i.ip_box,i.alias FROM baseline b JOIN ip_identity i USING(ip_key)
                         WHERE b.retired_ms IS NULL""").fetchone()


def accepted_config(db, local, row, legacy=False):
    preference = db.execute("SELECT * FROM preferences WHERE id=1").fetchone()
    if not preference or preference["revision"] != row["revision"]:
        raise ValueError("CONFIG_BINDING")
    obj = contract.strict_json(reveal(preference["payload"]).decode("utf-8"))
    if not legacy:
        obj=local.verify_config(obj)
    digest = local.digest(
        "settings",
        obj,
        row["revision"],
        row["ip_key"].hex(),
        row["route_key"].hex(),
        row["approval_set_hash"].hex(),
        row["config_hash"].hex(),
    )
    if not hmac.compare_digest(preference["hash"], digest):
        raise ValueError("CONFIG_BINDING")
    return obj


def repair(db, local):
    row = current(db)
    if not row:
        raise ValueError("NO_BASELINE")
    cfg = accepted_config(db, local, row)
    local.save_config(cfg)
    return True


def load(db, local):
    row = current(db)
    cfg = local.settings()
    if not row:
        if local.config.exists():
            raise ValueError("BASELINE_MISSING")
        return None, cfg
    if not local.config.exists() or accepted_config(db, local, row) != cfg:
        raise ValueError("CONFIG_MISMATCH")
    addr = str(ipaddress.ip_address(reveal(row["ip_box"]).decode("ascii")))
    if not hmac.compare_digest(contract.ip_key(local.secret, addr), row["ip_key"]):
        raise ValueError("IDENTITY")
    if (
        cfg["profile"] not in ("general","guarded") or not cfg["network"]["proxy_url"].endswith(f"//127.0.0.1:{row['proxy_port']}")
        or cfg["network"]["country"] != row["country"]
        or cfg["network"]["expected_asn"] != row["expected_asn"]
    ):
        raise ValueError("NETWORK_BINDING")
    return dict(
        rev=row["revision"],
        profile=cfg["profile"],
        country=row["country"],
        protocol=cfg["network"]["proxy_url"].split(":")[0],
        ip=addr,
        key=row["ip_key"],
        route=row["route_key"],
        approval=row["approval_set_hash"],
        alias=row["alias"],
        masked=masked(addr),
        port=row["proxy_port"],
        tun=cfg["network"]["tun_alias"],
        accepted=row["accepted_ms"],
    ), cfg


def preferences(db, local, cfg, revision, at):
    row = current(db)
    digest = local.digest(
        "settings",
        cfg,
        revision,
        row["ip_key"].hex(),
        row["route_key"].hex(),
        row["approval_set_hash"].hex(),
        row["config_hash"].hex(),
    )
    db.execute(
        "INSERT OR REPLACE INTO preferences VALUES(1,?,?,?,?)",
        (revision, digest, protect(canonical(cfg)), at),
    )
    ids = {s["id"] for s in cfg["manual_sites"]}
    for sid, removed in db.execute("SELECT sid,removed_ms FROM site_enrolled").fetchall():
        if sid in ids and removed:
            raise ValueError("SITE_REUSED")
        if sid not in ids and not removed:
            db.execute("UPDATE site_enrolled SET removed_ms=? WHERE sid=?", (at, sid))
    for sid in ids:
        db.execute("INSERT OR IGNORE INTO site_enrolled VALUES(?,?,NULL)", (sid, at))


def bind(db, local, settings, pin, chosen, g, net, at, *, confirmed=False, proof=None):
    cfg = local.verify_config(settings)
    previous = pin["rev"] if pin else 0
    general=cfg["profile"]=="general"
    if general and not proof:
        raise ValueError("APPROVAL_REQUIRED")
    candidates = [chosen] if general else guard.approved(g["cfg"])
    if not confirmed or chosen not in candidates or net["status"] != "OK" or not g["stable"]:
        raise ValueError("APPROVAL_REQUIRED")
    if not general and (
        net.get("approved") != local.digest("approval", candidates)
        or net.get("settings") != local.digest("cfg", guard.settings_key(g["cfg"]))
        or cfg["network"]["proxy_url"] != f"http://127.0.0.1:{net['port']}"
        or cfg["network"]["tun_alias"] != net["tun_alias"]
    ):
        raise ValueError("CONFIG_BINDING")
    if general and (net["url"]!=cfg["network"]["proxy_url"] or not net.get("owner_ok")):
        raise ValueError("CONFIG_BINDING")
    def accept(conn,rev):
        preferences(conn,local,cfg,rev,at)
        if proof:
            from onboarding import commit_proof
            commit_proof(conn,local,cfg,rev,chosen,net,at,proof)
        conn.execute("DELETE FROM extra_state WHERE name IN ('observer','reputation')")
    key = contract.ip_key(local.secret, chosen)
    ledger.install_baseline(
        db,
        previous=previous,
        chosen=key,
        route_key=net["route"],
        approved_hash=local.digest("approval",candidates),
        country=cfg["network"]["country"],
        config_hash=local.digest("config", cfg),
        port=net["port"],
        now_ms=at,
        confirmed=confirmed,
        approved_keys=[contract.ip_key(local.secret, x) for x in candidates],
        expected_asn=cfg["network"]["expected_asn"],
        identity=(ipaddress.ip_address(chosen).version, protect(chosen.encode("ascii")), alias()),
        on_accept=accept,
    )
    local.save_config(cfg)
    return load(db, local)


def change_settings(db, local, settings, pin, at):
    cfg = local.verify_config(settings)
    previous, old_cfg = load(db, local)
    if pin != previous or old_cfg["network"] != cfg["network"] or old_cfg["profile"]!=cfg["profile"] or old_cfg["extras"]["protection"]!=cfg["extras"]["protection"]:
        raise ValueError("APPROVAL_REQUIRED")
    with ledger.write_tx(db):
        preferences(db, local, cfg, pin["rev"], at)
        limits.record(db, at, "CONFIG_CHANGED", "USER_CONFIG", user=True)
    local.save_config(cfg)
    return load(db, local)


def identity(db, local, raw, at):
    k = contract.ip_key(local.secret, raw)
    db.execute(
        """INSERT INTO ip_identity VALUES(?,?,?,?,?,?) ON CONFLICT(ip_key)
       DO UPDATE SET last_ms=max(last_ms,excluded.last_ms)""",
        (k, ipaddress.ip_address(raw).version, protect(raw.encode("ascii")), alias(), at, at),
    )
    name = db.execute("SELECT alias FROM ip_identity WHERE ip_key=?", (k,)).fetchone()[0]
    return k, name


def last_good(db, pin):
    items = db.execute(
        """SELECT o.source,MAX(captured_ms) FROM observation o JOIN baseline b USING(revision)
      WHERE o.ip_key=? AND b.route_key=? AND o.outcome='OK' AND o.country=b.country AND b.country=?
      GROUP BY o.source""",
        (pin["key"], pin["route"],pin["country"]),
    ).fetchall()
    return dict(items)


def observe(db, local, pin, sample):
    kind = sample["kind"]
    source = sample["source"]
    at = sample["captured"]
    key = None
    if kind == "EXIT_CHANGED" or (source == "PROXY_V6" and kind == "OK"):
        key, name = identity(db, local, sample["seen_ip"], at)
        sample["seen_alias"] = name
        sample["masked"] = masked(sample["seen_ip"])
    elif kind == "OK":
        key = pin["key"]
        db.execute("UPDATE ip_identity SET last_ms=max(last_ms,?) WHERE ip_key=?", (at, key))
    if kind == "OK" and source != "PROXY_V6":
        row = db.execute(
            """SELECT country,captured_ms FROM comparable_geo WHERE ip_key=? AND route_key=?
           AND source=? AND target=? AND captured_ms<=? ORDER BY captured_ms DESC,observation_id DESC LIMIT 1""",
            (key, pin["route"], source, pin["country"],at),
        ).fetchone()
        if row:
            sample.update(previous=row[0], previous_ms=row[1])
    outcome = {
        "EXIT_CHANGED": "CHANGED",
        "CHALLENGE": "DENIED",
        "HTTP_403": "DENIED",
        "HTTP_401": "DENIED",
        "UNEXPECTED_REDIRECT": "HTTP_OTHER",
        "DNS": "UNAVAILABLE",
        "PROXY_REFUSED": "REFUSED",
        "CONNECT": "UNAVAILABLE",
    }.get(kind, kind)
    delta = sample.get("delta")
    db.execute(
        """INSERT INTO observation(revision,epoch,sample_id,batch_id,captured_ms,source,outcome,ip_key,
           country,asn,colo,warp,gateway,http_status,elapsed_ms,date_delta_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            pin["rev"],
            sample["epoch"],
            sample["request_id"],
            sample["batch"],
            at,
            source,
            outcome,
            key,
            sample.get("country"),
            sample.get("asn"),
            sample.get("colo"),
            sample.get("warp"),
            sample.get("gateway"),
            sample.get("http_status"),
            sample.get("elapsed"),
            None if delta is None else round(delta * 1000),
        ),
    )


def histories(db):
    obs = [
        dict(r)
        for r in db.execute("""SELECT o.captured_ms AS at,o.source,o.outcome,o.country,o.asn,o.http_status,
        o.colo,o.warp,o.gateway,b.country AS target,ii.alias,old.alias AS chosen,o.elapsed_ms,
        CASE WHEN o.outcome='OK' AND o.country IS NOT NULL THEN
            (SELECT cg.country FROM comparable_geo cg WHERE cg.ip_key=o.ip_key AND cg.route_key=b.route_key
             AND cg.target=b.country AND cg.source=o.source AND cg.observation_id<o.observation_id ORDER BY cg.observation_id DESC LIMIT 1)
            END AS previous
        FROM observation o JOIN baseline b ON b.revision=o.revision
        LEFT JOIN ip_identity ii ON ii.ip_key=o.ip_key JOIN ip_identity old ON old.ip_key=b.ip_key
        ORDER BY o.observation_id DESC LIMIT 300""")
    ]
    reviews = [
        dict(r)
        for r in db.execute("""SELECT at_ms AS at,subject,custom_site,binding,kind,result,country,
                      alias FROM manual_review LEFT JOIN ip_identity USING(ip_key)
                      ORDER BY review_id DESC LIMIT 250""")
    ]
    events = [
        dict(r)
        for r in db.execute("""SELECT a.at_ms AS at,a.kind,a.code,i.subject,i.custom_site,i.reason,
                 i.severity,i.binding FROM activity a LEFT JOIN incident i ON a.incident_id=i.incident_id
                 ORDER BY a.event_id DESC LIMIT 250""")
    ]
    decisions = [
        dict(r)
        for r in db.execute("""SELECT at_ms AS at,tray,route,guard,site,reason_codes
                 FROM decision_snapshot ORDER BY snapshot_id DESC LIMIT 150""")
    ]
    interruptions = [
        dict(r)
        for r in db.execute("""
        SELECT i.opened_ms AS at,i.closed_ms,i.resolution,ii.alias
        FROM incident i LEFT JOIN ip_identity ii USING(ip_key)
        WHERE i.subject='CLAUDE_GUARD' AND i.origin='AUTO' AND i.reason='GUARD_CLOSED'
        ORDER BY i.incident_id DESC LIMIT 250""")
    ]
    return dict(
        observations=obs,
        reviews=reviews,
        events=events,
        decisions=decisions,
        interruptions=interruptions,
    )


def export(db, local, alias_name=None, *, include=False):
    rows = db.execute(
        """SELECT o.captured_ms AS at_ms,o.source,o.outcome,o.country,o.asn,
            i.ip_box,i.alias,i.ip_key,b.country as target FROM observation o JOIN baseline b ON o.revision=b.revision
            JOIN ip_identity i ON i.ip_key=coalesce(o.ip_key,b.ip_key)
            WHERE (? IS NULL OR i.alias=?) ORDER BY o.observation_id""",
        (alias_name, alias_name),
    ).fetchall()
    if include and not alias_name:
        raise ValueError("SINGLE_IP_ONLY")
    secret = secrets.token_bytes(32)
    mapping = {}
    entries = []
    for row in rows:
        if row["alias"] not in mapping:
            addr = reveal(row["ip_box"]).decode("ascii")
            if contract.ip_key(local.secret, addr) != row["ip_key"]:
                raise ValueError("IDENTITY")
            mapping[row["alias"]] = addr
        addr = mapping[row["alias"]]
        outcome = row["outcome"]
        color = "RED" if outcome in {"CHANGED", "TLS_INVALID"} else "GRAY"
        if outcome == "OK":
            color = "GREEN" if row["country"] == row["target"] else "YELLOW" if row["country"] else "GRAY"
        entry = contract.export_row(
            dict(row, ip=addr, color=color), secret, confirmed_ip=addr if include else None
        )
        entry["result"] = outcome
        entries.append(entry)
    return json.dumps(
        dict(format="IPHealthMonitor.4.0", masked=not include, observations=entries),
        indent=2,
        ensure_ascii=False,
    )


def save_report(db, local, path, payload, include, at):
    path = Path(path)
    if (
        not path.is_absolute()
        or path.suffix.casefold() != ".json"
        or str(path).startswith("\\\\")
        or local.root.resolve() in path.resolve().parents
        or path.exists()
        or ":" in path.name
    ):
        raise ValueError("REPORT_PATH")
    # Create, never overwrite. Do not write outside the selected local location.
    with path.open("xb") as f:
        f.write(payload.encode("utf-8"))
        f.flush()
        os.fsync(f.fileno())
    with ledger.write_tx(db):
        limits.record(db, at, "EXPORT_IP" if include else "EXPORT_MASKED", "OBSERVATIONS", user=True)
