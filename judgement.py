"""Pure model reduction and single-transaction evidence/incident/snapshot updates."""

from __future__ import annotations

import re
import time

import contract
import incidents
import ledger
import limits
import repository
from sources import BUCKET, targets


def view(frame, opened):
    cfg = frame["cfg"]
    current = frame["valid"]
    t = frame["mono"]
    cf, info = targets(cfg)[:2]
    live = {
        k: v
        for k, v in frame["samples"].items()
        if current and v["epoch"] == frame["epoch"] and t < v["expires"]
    }
    one, two = live.get(cf, {}), live.get(info, {})

    def value(s):
        return s["country"] if s.get("kind") == "OK" else s.get("kind", "WAIT")

    paired = bool(one and two and contract.paired(one, two))
    expected = cfg["network"]["expected_asn"]
    asn = "DISABLED"
    if expected:
        asn = (
            "REQUIRED_MISSING"
            if not two.get("asn")
            else "MATCH"
            if two["asn"] == expected
            else "CHANGED"
        )
    flags = "UNKNOWN"
    if one.get("warp") in ("plus", "on") or one.get("gateway") == "on":
        flags = "UNEXPECTED"
    elif one.get("warp") == one.get("gateway") == "off":
        flags = "EXPECTED"
    if not cfg["sources"]["check_warp_gateway"]:
        flags = "DISABLED"
    delta1, delta2 = one.get("delta"), two.get("delta")
    if not paired and one and two:
        if one["received"] > two["received"]:
            delta2 = None
        else:
            delta1 = None
    clock = contract.public_clock_status(delta1, delta2)
    sites = [r for r in opened if r["origin"] == "MANUAL" and r["binding"] != "OTHER"]
    site = (
        "DENIED"
        if any(r["severity"] == "RED" for r in sites)
        else "REVIEW"
        if sites or frame["bypass"]
        else "UNTESTED"
    )
    routes = [r["severity"] for r in opened if r["subject"] == "ROUTE" and r["origin"] == "AUTO"]
    latch = "RED" if "RED" in routes else "YELLOW" if routes else "NONE"
    p6 = live.get("PROXY_V6", {}).get("kind", "WAIT" if cfg["ipv6"]["proxy_observation"] else "OFF")
    if any(r["subject"] == "ENV" and r["reason"] == "TLS_INVALID" for r in opened):
        p6 = "TLS_INVALID"
    elif p6 == "OK":
        p6 = "PUBLIC"
    elif p6 not in {"OFF", "TLS_INVALID", "REFUSED"}:
        p6 = "TIMEOUT"
    signals = dict(
        target=cfg["network"]["country"],
        pin=frame["pin_state"],
        proxy=frame["proxy"],
        storage="OK",
        epoch="CURRENT" if current else "INVALID",
        route_latch=latch,
        guard=frame["guard"],
        cf=value(one),
        ipinfo=value(two),
        paired=paired,
        clock=clock,
        asn=asn,
        flags=flags,
        v6=frame["v6"],
        proxy6=p6,
        site=site,
        due_items=list(frame["due"]),
    )
    return signals, contract.decide(signals), live


def reasons(frame, x, opened):
    codes = {r["reason"] for r in opened}
    if frame["reason"] != "OK":
        codes.add(frame["reason"])
    if x["guard"] == "CLOSED":
        codes.add("GUARD_CLOSED")
    if x["guard"] == "UNKNOWN":
        codes.add("GUARD_UNKNOWN")
    if x["v6"] == "CANDIDATE":
        codes.add("ROUTE_V6")
    if x["proxy6"] == "PUBLIC":
        codes.add("V6_EXIT")
    if x["due_items"]:
        codes.add("REVIEW_DUE")
    if not x["paired"]:
        codes.add("NO_PAIR")
    if x["asn"] == "REQUIRED_MISSING":
        codes.add("ASN_MISSING")
    if x["flags"] == "UNKNOWN":
        codes.add("FLAGS_UNKNOWN")
    if x["clock"] == "UNKNOWN":
        codes.add("CLOCK_UNKNOWN")
    for p in ("cf", "ipinfo"):
        v = x[p]
        if not re.fullmatch("[A-Z]{2}", v):
            codes.add(p.upper() + "_" + v)
    return ",".join(sorted(codes)) or "OK"


def snapshot(db, frame, opened, at, batch=None):
    x, d, _ = view(frame, opened)
    codes = reasons(frame, x, opened)
    db.execute(
        """INSERT INTO decision_snapshot(at_ms,revision,epoch,batch_id,policy,route,guard,site,
        environment,topology,pending_reviews,tray,reason_codes) VALUES(?,?,?,?,'4.0',?,?,?,?,?,?,?,?)""",
        (
            at,
            frame["revision"],
            frame["epoch"],
            batch,
            d.route,
            d.guard,
            d.site,
            d.environment,
            d.topology,
            d.pending_reviews,
            d.tray,
            codes,
        ),
    )


def local_transition(db, local, pin, frame, at, epoch_change=False):
    with ledger.write_tx(db):
        old = incidents.active(db)
        if epoch_change:
            limits.record(db, at, "NETWORK_EPOCH", "RECHECK")
        if frame["guard"] == "CLOSED":
            if not any(r["subject"] == "CLAUDE_GUARD" for r in old):
                incidents.auto_issue(db, local, pin, "GUARD_CLOSED", "RED", at, subject="CLAUDE_GUARD")
        elif frame["guard"] == "REPORTED" or frame.get("friend_off"):
            for row in old:
                if row["subject"] == "CLAUDE_GUARD":
                    incidents.automatic_close(db, row, at)
        if pin and frame["reason"] == "GUARD_EXIT":
            if not any(r["reason"] == "EXIT_CHANGED" for r in old):
                incidents.auto_issue(db, local, pin, "EXIT_CHANGED", "RED", at)
        if pin and frame["reason"] in ("PROXY_CHANGE", "SETTINGS", "APPROVAL", "PORT_TUN"):
            if not any(r["reason"] == "PROXY_CHANGE" for r in old):
                incidents.auto_issue(db, local, pin, "PROXY_CHANGE", "RED", at)
        opened = incidents.active(db)
        snapshot(db, frame, opened, at)
        return opened


def accept(db, local, pin, frame, sample, first_good, cancel):
    """The cancelled epoch can spend a reservation but cannot update current decisions."""
    at = frame["at"]
    with ledger.write_tx(db):
        baseline = repository.current(db)
        row = db.execute(
            "SELECT bucket FROM request_budget WHERE request_id=?", (sample["request_id"],)
        ).fetchone()
        if (
            not row
            or row[0] != BUCKET[sample["source"]]
            or not baseline
            or sample["revision"] != baseline["revision"]
            or sample["epoch"] != frame["epoch"]
            or sample["source"] not in targets(frame["cfg"])
            or sample["ip_key"] != pin["key"]
            or sample["route_key"] != pin["route"]
            or cancel.is_set()
            or sample["expires"] <= time.monotonic()
        ):
            limits.apply(db, sample, at, stale=True)
            return None
        repository.observe(db, local, pin, sample)
        circuit = limits.apply(db, sample, at)
        old = incidents.active(db)
        x, _, live = view(frame, old)
        source = sample["source"]

        def problem(reason, color, detail=""):
            incidents.auto_issue(db, local, pin, reason, color, at, detail=detail)

        if source == "PROXY_V6":
            if sample["kind"] == "TLS_INVALID":
                incidents.auto_issue(db, local, pin, "TLS_INVALID", "RED", at, subject="ENV")
            if sample["kind"] == "OK" and sample.get("trial"):
                for r in old:
                    if r["subject"] == "ENV" and r["reason"] == "TLS_INVALID":
                        incidents.automatic_close(db, r, at)
        else:
            issue = False
            if sample["kind"] == "EXIT_CHANGED":
                problem("EXIT_CHANGED", "RED")
                issue = True
            if sample["kind"] == "TLS_INVALID":
                problem("TLS_INVALID", "RED", BUCKET[source])
                issue = True
            if sample["kind"] == "OK" and sample["country"] != frame["cfg"]["network"]["country"]:
                dual = x["paired"] and x["cf"] != frame["cfg"]["network"]["country"] and x["ipinfo"] != frame["cfg"]["network"]["country"]
                problem("GEO_MULTI" if dual else "GEO_SINGLE", "RED" if dual else "YELLOW")
                issue = True
            if x["flags"] == "UNEXPECTED" and source == "CLOUDFLARE":
                problem("WARP_GATEWAY", "YELLOW")
                issue = True
            if x["asn"] == "CHANGED" and source.startswith("IPINFO"):
                problem("ASN_CHANGED", "YELLOW")
                issue = True
            if x["clock"] == "YELLOW":
                problem("CLOCK", "YELLOW")
                issue = True
            if issue or sample["kind"] != "OK":
                first_good = None
            if x["paired"]:
                healthy = (
                    x["cf"] == x["ipinfo"] == frame["cfg"]["network"]["country"]
                    and x["clock"] != "YELLOW"
                    and x["flags"] != "UNEXPECTED"
                    and x["asn"] not in ("REQUIRED_MISSING", "CHANGED")
                    and frame["reason"] == "OK"
                )
                pending = [r for r in old if r["subject"] == "ROUTE" and r["origin"] == "AUTO"]
                if any(r["reason"] == "CLOCK" for r in pending):
                    for key in targets(frame["cfg"])[:2]:
                        delta = live[key].get("delta")
                        if type(delta) not in (int, float) or not -30 <= delta <= 30:
                            healthy = False
                if any(r["reason"] == "WARP_GATEWAY" for r in pending) and x["flags"] != "EXPECTED":
                    healthy = False
                if any(limits.state(db, k)["state"] != "RUN" for k in ("CF", "IPINFO")):
                    healthy = False
                if pending and healthy:
                    current = dict(
                        good=True,
                        batch=sample["batch"],
                        epoch=sample["epoch"],
                        mono=sample["received"],
                        scope=(pin["key"], pin["route"]),
                    )
                    if contract.resolved_by_pair(
                        first_good, current, frame["cfg"]["sources"]["confirm_recovery_min_s"]
                    ):
                        for r in pending:
                            incidents.automatic_close(db, r, at)
                        first_good = None
                    elif not first_good:
                        first_good = current
                        for r in pending:
                            limits.record(db, at, "RECOVERY_SAMPLE", "FIRST_GOOD", r["id"])
                else:
                    first_good = None
        opened = incidents.active(db)
        snapshot(db, frame, opened, at, sample["batch"])
        if cancel.is_set():
            raise InterruptedError("STALE_EPOCH")
    return opened, first_good, circuit, sample
