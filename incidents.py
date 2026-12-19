"""Reversible status requires evidence. Reading a notification never closes a case."""

from __future__ import annotations

from contract import check_country
from ledger import due_items, write_tx
from limits import record

STANDARD = {
    "MUSE": "Muse",
    "PAYPAL":"PayPal", "WEBRTC":"WebRTC",
    "CHATGPT": "ChatGPT",
    "CODEX_CLI": "Codex CLI",
    "CLAUDE_WEB": "Claude 网页",
    "CLAUDE_CODE": "Claude Code",
    "GEMINI": "Gemini",
    "GOOGLE": "Google",
    "SPUR": "Spur",
    "local_ce10000000000001": "Claude 桌面端",
    "local_ce10000000000002": "YouTube",
}
BINDING = {"UNKNOWN": "出口未核实", "SAME": "已核实固定出口", "OTHER": "确认另一出口"}
RESULTS = {
    "EXPECTED": "地区符合预期",
    "UNEXPECTED": "地区不符",
    "ANONYMOUS": "被标为匿名代理",
    "NOT_ANONYMOUS": "未发现匿名标记",
    "UNCERTAIN": "无法确认",
    "DENIED": "明确拒绝该地区",
    "RECOVERED": "已有正常证据",
    "OTHER_ROUTE": "实际为另一出口",
    "FALSE_POSITIVE": "确认误报",
}
REASONS = {
    "EXIT_CHANGED": "公网出口不符",
    "GEO_SINGLE": "单个来源地区不符",
    "GEO_MULTI": "两家地区均偏离预期",
    "TLS_INVALID": "证书校验失败",
    "ASN_CHANGED": "网络归属变化",
    "CLOCK": "系统时间偏差",
    "WARP_GATEWAY": "WARP / Gateway 异常",
    "GUARD_CLOSED": "守护报告暂停",
    "PROXY_CHANGE": "本地代理身份变化",
    "SITE_DENIED": "明确的地区限制",
    "SITE_REGION": "站点地区不符",
    "REPUTATION": "匿名代理标记",
    "V6_EXIT": "代理 IPv6 出口",
    "SYSTEM_FAULT": "系统状态异常",
    "SPLIT": "分流需复核",
}
SUBJECT = {"ROUTE": "固定出口", "ENV": "代理 IPv6", "CLAUDE_GUARD": "Claude 守护", "SYSTEM": "本机"}


def names(cfg):
    return {**STANDARD, **{s["id"]: s["label"] for s in cfg["manual_sites"]}}


def label(row, cfg):
    key = row.get("custom_site") or row.get("subject")
    return SUBJECT.get(key) or names(cfg).get(key, "已移除站点")


def subjects(sid):
    return ("OTHER", sid) if sid.startswith("local_") else (sid, None)


def active(db):
    return [
        dict(r)
        for r in db.execute("""SELECT incident_id AS id,ip_key,binding,subject,custom_site,origin,
       reason,severity,opened_ms,last_seen_ms,ack_ms,scope_key FROM incident WHERE closed_ms IS NULL
       ORDER BY CASE severity WHEN 'RED' THEN 1 ELSE 2 END,last_seen_ms DESC,incident_id DESC""")
    ]


def open_issue(db, scope, key, binding, subject, custom, origin, reason, color, at):
    exists = db.execute(
        """SELECT incident_id,severity FROM incident WHERE scope_key=? AND subject=?
              AND origin=? AND reason=? AND closed_ms IS NULL""",
        (scope, subject, origin, reason),
    ).fetchone()
    if exists:
        up = exists[1] == "YELLOW" and color == "RED"
        db.execute(
            "UPDATE incident SET last_seen_ms=max(last_seen_ms,?),severity=? WHERE incident_id=?",
            (at, color if up else exists[1], exists[0]),
        )
        if up:
            record(db, at, "UPGRADE", reason, exists[0])
        return exists[0]
    iid = db.execute(
        """INSERT INTO incident(scope_key,ip_key,binding,subject,custom_site,origin,reason,
               severity,opened_ms,last_seen_ms) VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (scope, key, binding, subject, custom, origin, reason, color, at, at),
    ).lastrowid
    record(db, at, "OPEN", reason, iid, user=origin == "MANUAL")
    return iid


def auto_issue(db, local, pin, reason, color, at, *, subject="ROUTE", detail=""):
    key = pin["key"] if pin else None
    scope = local.digest(
        "automatic", key.hex() if key else "", pin["route"].hex() if pin else "", subject, detail
    )
    return open_issue(
        db, scope, key, "SAME" if key else "UNKNOWN", subject, None, "AUTO", reason, color, at
    )


def close(db, iid, at, resolution="RECOVERED", user=False):
    changed = db.execute(
        """UPDATE incident SET resolution=?,closed_ms=? WHERE incident_id=? AND closed_ms IS NULL""",
        (resolution, at, iid),
    ).rowcount
    if changed != 1:
        raise ValueError("INCIDENT_CLOSED")
    record(db, at, "CLOSE", resolution, iid, user)


def automatic_close(db, row, at):
    if row["origin"] != "AUTO":
        raise ValueError("MANUAL_ONLY")
    if at >= row["last_seen_ms"]:
        close(db, row["id"], at)


def acknowledge(db, iid, at):
    with write_tx(db):
        changed = db.execute(
            """UPDATE incident SET ack_ms=? WHERE incident_id=? AND closed_ms IS NULL AND ack_ms IS NULL""",
            (at, iid),
        ).rowcount
        if changed:
            record(db, at, "ACK", "ACK", iid, True)
    return bool(changed)


def manual(db, local, pin, cfg, sid, binding, result, country, at):
    if not pin or sid not in names(cfg) or binding not in BINDING:
        raise ValueError("SITE")
    if country:
        check_country(country)
    if sid == "SPUR":
        kind = "REPUTATION"
        if result not in {"ANONYMOUS", "NOT_ANONYMOUS", "UNCERTAIN"} or country:
            raise ValueError("REPUTATION")
    else:
        kind = "DENIAL" if result == "DENIED" else "REGION"
        if result not in {"EXPECTED", "UNEXPECTED", "DENIED", "UNCERTAIN"}:
            raise ValueError("RESULT")
        if (result == "UNEXPECTED" and country == cfg["network"]["country"]) or (
            result == "EXPECTED" and country not in {cfg["network"]["country"], None}
        ):
            raise ValueError("COUNTRY")
    subj, custom = subjects(sid)
    key = pin["key"] if binding == "SAME" else None
    scope = local.digest("manual", sid, binding, key.hex() if key else "", kind)
    reason = {"UNEXPECTED": "SITE_REGION", "ANONYMOUS": "REPUTATION", "DENIED": "SITE_DENIED"}.get(
        result
    )
    with write_tx(db):
        iid = None
        if reason and binding != "OTHER":
            iid = open_issue(
                db,
                scope,
                key,
                binding,
                subj,
                custom,
                "MANUAL",
                reason,
                "RED" if result == "DENIED" else "YELLOW",
                at,
            )
        db.execute(
            """INSERT INTO manual_review(at_ms,subject,custom_site,scope_key,ip_key,binding,kind,result,
                country,incident_id) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (at, subj, custom, scope, key, binding, kind, result, country, iid),
        )
    return iid


def resolve(db, iid, resolution, at):
    if resolution not in {"RECOVERED", "OTHER_ROUTE", "FALSE_POSITIVE"}:
        raise ValueError("RESOLUTION")
    with write_tx(db):
        row = next((r for r in active(db) if r["id"] == iid and r["origin"] == "MANUAL"), None)
        if not row:
            raise ValueError("MANUAL_ONLY")
        other = resolution == "OTHER_ROUTE"
        binding = "OTHER" if other else row["binding"]
        key = None if other else row["ip_key"]
        db.execute(
            """INSERT INTO manual_review(at_ms,subject,custom_site,scope_key,ip_key,binding,kind,
           result,incident_id) VALUES(?,?,?,?,?,?,'RESOLUTION',?,?)""",
            (at, row["subject"], row["custom_site"], row["scope_key"], key, binding, resolution, iid),
        )
        close(db, iid, at, resolution, user=True)


def reminders(db, local, pin, cfg, at):
    if not pin:
        return {}, []
    starts = dict(db.execute("SELECT sid,since_ms FROM site_enrolled WHERE removed_ms IS NULL"))
    first = db.execute("SELECT min(accepted_ms) FROM baseline WHERE ip_key=?", (pin["key"],)).fetchone()[
        0
    ]
    prefs = cfg["reviews"]
    days = {sid: prefs.get(sid.lower() + "_days", prefs["session_days"]) for sid in STANDARD}
    days.update({s["id"]: s["days"] for s in cfg["manual_sites"]})
    last = dict(
        db.execute(
            """SELECT coalesce(custom_site,subject),max(at_ms) FROM manual_review
        WHERE binding='SAME' AND ip_key=? AND result NOT IN ('UNCERTAIN','OTHER_ROUTE','FALSE_POSITIVE')
        GROUP BY coalesce(custom_site,subject)""",
            (pin["key"],),
        )
    )
    pending = due_items(
        [
            dict(id=s, days=d, last_valid_ms=last.get(s), started_ms=max(first, starts.get(s, 0)))
            for s, d in days.items()
        ],
        at,
    )
    keys = {local.digest("due", pin["key"].hex(), s, deadline): s for s, deadline in pending.items()}
    claimed = set(
        r[0]
        for r in db.execute(
            "SELECT notice_key FROM notice_claim WHERE topic='REVIEW_DUE' AND cleared_ms IS NULL"
        )
    )
    new = []
    if claimed != set(keys):
        with write_tx(db):
            for k in claimed - set(keys):
                db.execute(
                    "UPDATE notice_claim SET cleared_ms=max(claimed_ms,?) WHERE notice_key=?", (at, k)
                )
            for k in set(keys) - claimed:
                created = db.execute(
                    """INSERT OR IGNORE INTO notice_claim VALUES(?,'REVIEW_DUE',?,NULL)""", (k, at)
                ).rowcount
                if created:
                    new.append(keys[k])
    return pending, new


class GuardNotices:
    """Only damp transient Windows balloons. Never delay the tray or the evidence ledger."""

    def __init__(self, delay=5.0):
        self.delay = delay
        self.pending = None
        self.warned = None

    def observe(self, report, iid, identity, mono):
        if report == "REPORTED":
            recovered = self.warned is not None
            self.pending = self.warned = None
            return "RECOVERED" if recovered else None
        if report != "CLOSED" or iid is None:
            self.pending = None
            return None
        if self.warned == iid:
            return None
        if self.pending is None or self.pending[0] != iid:
            self.pending = (iid, mono)
        if identity == "mismatch" or mono - self.pending[1] >= self.delay:
            self.warned = iid
            return "IDENTITY" if identity == "mismatch" else "PAUSED"
        return None
