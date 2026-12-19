"""v3.1 离线判定参考。只处理传入的模拟值。没有网络、系统设置或进程控制接口。"""

from __future__ import annotations

import datetime as dt
import hmac
import ipaddress
import json
import math
import re
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any
from pathlib import Path

REGIONS = json.loads((Path(__file__).parent / 'regions.json').read_text('utf-8'))
COUNTRIES = REGIONS['countries']

TICKS = 10_000_000
STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?Z", re.ASCII)
UNIX = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
A = "192.0.2.10"  # RFC 5737 测试占位符，只用于向量
B = "198.51.100.29"


def strict_json(text):
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise ValueError("DUPLICATE_KEY")
            result[key] = value
        return result

    def invalid(_):
        raise ValueError("NONFINITE_NUMBER")

    def decimal(raw):
        n = float(raw)
        if not math.isfinite(n):
            invalid(raw)
        return n

    return json.loads(text, object_pairs_hook=pairs, parse_constant=invalid, parse_float=decimal)


def validate_config(obj, schema):
    from jsonschema import Draft202012Validator

    validator = Draft202012Validator(schema)
    if not validator.is_valid(obj):
        raise ValueError("CONFIG_SCHEMA")  # 不回显无效值
    src = obj["sources"]
    if src["geo_ttl_min"] < src["geo_interval_min"] + 5:
        raise ValueError("TTL_MARGIN")
    if src["confirm_recovery_min_s"] < src["manual_min_s"]:
        raise ValueError("RECOVERY_COOLDOWN")
    for field in ("proxy_url", "tun_alias"):
        value = obj["network"][field]
        if any(ord(c) < 32 for c in value) or value != value.strip():
            raise ValueError("CONTROL_CHARACTER")
    for group in obj.values():
        if isinstance(group, dict) and any(type(v) is float for v in group.values()):
            raise ValueError("CONFIG_INTEGER")
    if type(obj["schema_version"]) is not int:
        raise ValueError("CONFIG_INTEGER")
    if obj["schema_version"] == 4:
        net, mode = obj["network"], obj["profile"]
        url = net["proxy_url"]
        if mode == "setup":
            if url or net["country"] or net["pin_source"]!="unbound":
                raise ValueError("CONFIG_SCHEMA")
        elif not url or mode!="observe" and not net["country"]:
            raise ValueError("CONFIG_SCHEMA")
        if mode=="guarded" and (net["pin_source"]!="guard_confirmed" or not net["tun_alias"] or not url.startswith("http://")):
            raise ValueError("CONFIG_SCHEMA")
        if mode=="general" and net["pin_source"]!="pair_confirmed":
            raise ValueError("CONFIG_SCHEMA")
    custom = obj["manual_sites"]
    if any(
        type(x["days"]) is not int or x["label"].strip() != x["label"] or x["id"] != x["id"].strip()
        for x in custom
    ):
        raise ValueError("SITE_FIELD")
    if any(len(set(x[field].casefold() for x in custom)) != len(custom) for field in ("id", "label")):
        raise ValueError("SITE_DUPLICATE")
    return True


def ticks(text):
    """UTC 字符串保持 100 ns 精度，拒绝无时区和非 UTC 的输入。"""
    m = STAMP.fullmatch(text)
    if not m:
        raise ValueError("INVALID_UTC")
    t = dt.datetime.fromisoformat(m.group(1)).replace(tzinfo=dt.timezone.utc)
    delta = t - UNIX
    return (delta.days * 86400 + delta.seconds) * TICKS + int((m.group(2) or "").ljust(7, "0"))


def fresh(now, timestamp, seconds, future=2):
    return -future * TICKS <= now - timestamp <= seconds * TICKS


def positive(n):
    return type(n) is int and n > 0


def _fresh_close(data, now, *, gate):
    """各文件独立作否决判断。不能把旧文件的历史关闭当成当前状态。"""
    if not isinstance(data, dict):
        return False
    try:
        if gate:
            return fresh(now, ticks(data["updatedAt"]), 3, 1) and (
                data.get("status") == "closed"
                or data.get("permitsEnabled") is False
                or data.get("persistentVerified") is False
            )
        return fresh(now, ticks(data["checkedAt"]), 15) and (
            data.get("status") == "blocked" or data.get("networkPaused") is True
        )
    except (TypeError, KeyError, ValueError, OverflowError):
        return False


def guard_report(state, gate, dog, cfg, now, *, consistent=True, identities="unavailable"):
    """输入为一次协调读取的文件内容。返回文件报告，不能代替真实 WFP 判决。"""
    if (
        identities == "mismatch"
        or _fresh_close(state, now, gate=False)
        or _fresh_close(gate, now, gate=True)
    ):
        return "CLOSED"
    try:
        if consistent is not True:
            return "UNKNOWN"
        gs = ticks(gate["updatedAt"])
        if not fresh(now, gs, 3, 1):
            return "UNKNOWN"
        if identities not in ("verified", "unavailable"):
            return "UNKNOWN"
        if not positive(gate["ownerPid"]) or gs < ticks(gate["ownerStartedAtUtc"]):
            return "UNKNOWN"
        if gate["persistentVerified"] is not True:
            return "UNKNOWN"
        if (
            gate["permitsEnabled"] is not True
            or gate["status"] != "healthy"
            or gate["reason"] != "healthy"
        ):
            return "UNKNOWN"
        stamp = ticks(state["checkedAt"])
        if not fresh(now, stamp, 15) or not positive(state["guardProcessId"]):
            return "UNKNOWN"
        if state["status"] != "healthy" or state["networkPaused"] is not False:
            return "UNKNOWN"
        if ticks(gate["observedGuardianCheckedAt"]) != stamp:
            return "UNKNOWN"
        if (
            state["diagnosticOnly"] is not False
            or state["reasons"] != []
            or state["protectionMode"] != "network-pause"
            or state["networkGateCoverage"] is not True
            or state["protectionCoverage"] != "covered"
            or state["toolProtectionCoverage"] != "covered"
        ):
            return "UNKNOWN"
        wd = ticks(dog["updatedAt"])
        if not positive(dog["pid"]) or wd < ticks(dog["startedAtUtc"]) or not fresh(now, wd, 3):
            return "UNKNOWN"
        start = ticks(state["guardianStartedAtUtc"])
        coverage = ticks(state["coverageCheckedAt"])
        probe = ticks(state["lastProbe"])
        if min(stamp, probe, coverage) < start or max(coverage, probe) > stamp:
            return "UNKNOWN"
        interval, timeout, port = (
            cfg[k] for k in ("probeIntervalSeconds", "probeTimeoutSeconds", "proxyPort")
        )
        if not all(positive(n) for n in (interval, timeout, port)) or timeout > 60 or port > 65535:
            return "UNKNOWN"
        if not fresh(now, coverage, 50) or not fresh(now, probe, min(40, interval + timeout + 2)):
            return "UNKNOWN"
        approved = cfg["approvedExitIps"]
        if (
            not isinstance(approved, list)
            or not approved
            or not all(isinstance(x, str) for x in approved)
        ):
            return "UNKNOWN"
        if (
            type(cfg["tunAlias"]) is not str
            or not cfg["tunAlias"]
            or type(state["lastProbeIp"]) is not str
        ):
            return "UNKNOWN"
        ips = {ipaddress.ip_address(x) for x in approved}
        if (
            ipaddress.ip_address(state["lastProbeIp"]) not in ips
            or state["proxy"] != f"http://127.0.0.1:{port}"
            or state["tunAlias"] != cfg["tunAlias"]
        ):
            return "CLOSED"
        return "REPORTED"
    except (TypeError, KeyError, ValueError, OverflowError):
        return "UNKNOWN"


def route_v6(audit_complete, routes):
    """每个条目是操作系统选出的接口和源地址。下一跳即使为 fe80:: 也不能排除。"""
    missing = audit_complete is not True
    for row in routes:
        if row is None:  # 已明确无路由
            continue
        try:
            src = ipaddress.IPv6Address(row["source"])
            if type(row["is_tun"]) is not bool or type(row["usable"]) is not bool:
                missing = True
                continue
            if (
                row["usable"]
                and src.is_global
                and not src.is_multicast
                and not src.is_reserved
                and not src.is_site_local
                and not src.ipv4_mapped
                and not row["is_tun"]
            ):
                return "CANDIDATE"
        except (ValueError, KeyError, TypeError):
            missing = True
    return "UNKNOWN" if missing else "NOT_SEEN"


def check_country(code):
    if not isinstance(code, str) or not re.fullmatch("[A-Z]{2}", code) or code not in COUNTRIES:
        raise ValueError("COUNTRY")
    return code


def extract_geo(provider, body, expected_ip):
    """只接收已经过 TLS、HTTP 200 和大小校验的受控样本。先核对 IP，后解析定位。"""
    if not isinstance(body, str) or len(body.encode("utf-8")) > 65536:
        raise ValueError("BODY_SIZE")
    if provider == "CF":
        fields = {}
        for line in body.splitlines():
            if not line:
                continue
            k, sep, val = line.partition("=")
            if not sep or not k or k in fields:
                raise ValueError("FORMAT")
            fields[k] = val
    elif provider in {"IPINFO_PUBLIC", "IPINFO_LITE"}:
        fields = strict_json(body)
        if not isinstance(fields, dict):
            raise ValueError("FORMAT")
    else:
        raise ValueError("PROVIDER")
    if type(fields.get("ip")) is not str or "%" in fields["ip"]:
        raise ValueError("IP_FORMAT")
    seen = ipaddress.ip_address(fields["ip"])
    code = fields.get({"CF": "loc", "IPINFO_PUBLIC": "country", "IPINFO_LITE": "country_code"}[provider])
    if expected_ip is not None and seen != ipaddress.ip_address(expected_ip):
        # 先报告换线。即使地区缺失或无效，也不能降格成普通格式失败。
        try:
            country = check_country(code)
        except ValueError:
            country = None
        # seen_ip 是进程内临时值，不可直接进入日志、UI 或导出。
        return {"kind": "EXIT_CHANGED", "seen_ip": str(seen), "country": country}
    country = check_country(code)
    out = {"kind": "OK", "country": country, "provider": "CF" if provider == "CF" else "IPINFO"}
    if expected_ip is None:
        if not seen.is_global or seen.is_reserved or seen.is_multicast or getattr(seen,"ipv4_mapped",None):
            raise ValueError("IP_FORMAT")
        out["seen_ip"] = str(seen)
    if provider == "CF":
        for key, values in (("warp", ("on", "off", "plus")), ("gateway", ("on", "off"))):
            out[key] = fields.get(key) if fields.get(key) in values else "unknown"
        colo = fields.get("colo")
        out["colo"] = colo if isinstance(colo, str) and re.fullmatch("[A-Z]{3}", colo) else None
    else:
        raw = fields.get("org" if provider == "IPINFO_PUBLIC" else "asn")
        pattern = (
            r"AS([1-9][0-9]{0,9})(?:\s.*)?" if provider == "IPINFO_PUBLIC" else r"AS([1-9][0-9]{0,9})"
        )
        match = re.fullmatch(pattern, raw) if isinstance(raw, str) else None
        out["asn"] = int(match[1]) if match and int(match[1]) <= 4294967295 else None
    return out


def clock_hint(date_header, send, receive, rtt, *, age=None, cache_hit=False):
    """POSIX 秒。返回服务器时间减本机中点时间。无可信样本时返回 None。"""
    if (
        cache_hit
        or age not in (None, "0")
        or not 0 <= rtt <= 4
        or abs((receive - send) - rtt) > 1
        or receive < send
    ):
        return None
    try:
        t = parsedate_to_datetime(date_header)
        if t.tzinfo is None or t.utcoffset() != dt.timedelta(0):
            return None
        return t.timestamp() - (send + receive) / 2
    except (TypeError, ValueError, OverflowError, OSError, AttributeError):
        return None


def clock_status(samples, *, verified_groups=frozenset()):
    """同代次 90 秒内的合格样本。默认一期没有独立时源。二期测试才传显式可信组。"""
    public = {"unknown", "http", "cf", "cloudflare", "ipinfo", "ipinfo_public", "ipinfo_lite"}
    groups = {
        g
        for g in verified_groups
        if isinstance(g, str) and g.strip() and g.strip().casefold() not in public
    }
    valid = [
        (group if isinstance(group, str) and group in groups else "unknown", delta)
        for group, delta in samples
        if type(delta) in (float, int) and math.isfinite(delta)
    ]
    if not valid:
        return "UNKNOWN"
    for sign in (-1, 1):
        if len({g for g, d in valid if sign * d > 120 and g and g != "unknown"}) >= 2:
            return "RED"
    return "YELLOW" if max(abs(d) for _, d in valid) > 30 else "GREEN"


def public_clock_status(cf_delta, ipinfo_delta):
    """一期唯一入口，按同一未知时源处理，不从供应商名字推断时源相互独立。"""
    return clock_status([("unknown", cf_delta), ("unknown", ipinfo_delta)])


def comparable(old, new):
    """历史比较不绑定易变的 PID、网络代次和启动时间。"""
    keys = ("ip_key", "route_key", "source", "target")
    if (
        old.get("outcome") != "OK"
        or new.get("outcome") != "OK"
        or not all(old.get(k) and old[k] == new.get(k) for k in keys)
        or not all(row.get("approved") is True for row in (old, new))
    ):
        return None
    before = check_country(old["country"])
    after = check_country(new["country"])
    return f"{before}->{after}" if before != after else None


def current_attempt(sample, active, monotonic_now):
    """ip_key 是发起时绑定的目标，换线时 seen_ip_key 另存。过代、迟到、超时均不接纳。"""
    keys = ("epoch", "revision", "ip_key", "source", "request_id", "route_key", "target")
    return bool(
        all(sample.get(k) and sample[k] == active.get(k) for k in keys)
        and all(
            type(sample.get(key)) in (float, int) and math.isfinite(sample[key])
            for key in ("started", "received", "expires")
        )
        and sample["started"] <= sample["received"] <= monotonic_now < sample["expires"]
    )


def current_sample(sample, active, monotonic_now):
    """仅限可参与定位的成功结果，CHANGED 仍可由 current_attempt 绑定到独立事件。"""
    return (
        sample.get("outcome") == "OK"
        and current_attempt(sample, active, monotonic_now)
        and sample.get("seen_ip_key", sample["ip_key"]) == sample["ip_key"]
    )


def ip_key(key, ip):
    """实际密钥放在当前用户受保护存储。本函数只做确定性标识，不能当作加密。"""
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("KEY")
    address = ipaddress.ip_address(ip)
    return hmac.digest(key, b"iphealth3\0" + bytes([address.version]) + address.packed, "sha256")


def export_row(raw, report_key, *, confirmed_ip=None):
    """重建允许列，丢弃自由文本和额外键。confirmed_ip 只对单次指定的精确地址生效。"""
    if type(raw.get("ip")) is not str or "%" in raw["ip"]:
        raise ValueError("IP")
    address = ipaddress.ip_address(raw["ip"])
    key = ip_key(report_key, address)
    if isinstance(confirmed_ip, str) and str(address) == confirmed_ip:
        public = str(address)
    elif address.version == 4:
        public = str(address).rsplit(".", 1)[0] + ".*"
    else:
        public = str(ipaddress.ip_network((address, 48), strict=False))
    if raw.get("source") not in {
        "CLOUDFLARE",
        "IPINFO_PUBLIC",
        "IPINFO_LITE",
        "GUARD",
        "LOCAL",
        "PROXY_V6",
    }:
        raise ValueError("SOURCE")
    if raw.get("color") not in {"GREEN", "YELLOW", "GRAY", "RED"}:
        raise ValueError("COLOR")
    if type(raw.get("at_ms")) is not int or raw["at_ms"] < 0:
        raise ValueError("AT")
    result = dict(
        at_ms=raw["at_ms"],
        source=raw["source"],
        color=raw["color"],
        alias="IP-" + key.hex()[:12].upper(),
        ip=public,
    )
    if raw.get("country") is not None:
        result["country"] = check_country(raw["country"])
    if positive(raw.get("asn")) and raw["asn"] <= 4294967295:
        result["asn"] = raw["asn"]
    return result


def paired(one, two, max_span_s=90):
    """调用前先对单份结果执行 current_sample。只接收本轮的一对不同供应方。"""
    return (
        one.get("outcome") == two.get("outcome") == "OK"
        and all(
            one.get(k) and one[k] == two.get(k)
            for k in ("epoch", "batch", "revision", "ip_key", "route_key")
        )
        and {one.get("provider"), two.get("provider")} == {"CF", "IPINFO"}
        and all(type(s.get("received")) in (int, float) for s in (one, two))
        and abs(one["received"] - two["received"]) <= max_span_s
    )


def cooldown(*, now_ms, last_ms, gap_s, server_until_ms=None, trusted=True):
    """返回至少还需等待的毫秒。None 表示时钟或服务端要求待复核，不自动请求。"""
    if not trusted or now_ms < last_ms or not 300 <= gap_s <= 86400:
        return None
    if server_until_ms is not None and server_until_ms - now_ms > 7 * 86400_000:
        return None
    return max(0, last_ms + gap_s * 1000 - now_ms, (server_until_ms or 0) - now_ms)


LIMIT_STATES = {"RUN", "PAUSED", "CLOCK_HOLD", "SERVER_HOLD", "SECURITY_HOLD"}
NO_SAMPLE = {"SKIP", "LOCAL_OFFLINE", "STALE_EPOCH", "CANCELLED", "NOT_SENT"}
SECURITY_STOP = {
    "TLS_INVALID",
    "HTTP_401",
    "HTTP_403",
    "AUTH_INVALID",
    "CHALLENGE",
    "REDIRECT",
    "UNEXPECTED_REDIRECT",
    "HTTP_3XX",
}


def response_outcome(status, *, challenged=False):
    """只分类响应。候选 200 仍须经过正文、出口和代次校验才能产生 OK。"""
    if type(status) is not int or not 100 <= status <= 599:
        return "FORMAT"
    if challenged:
        return "CHALLENGE"
    if 300 <= status < 400:
        return "UNEXPECTED_REDIRECT"
    if status in (401, 403, 429):
        return f"HTTP_{status}"
    return "CHECK_BODY" if status == 200 else "HTTP_OTHER"


def may_probe(state, *, manual=False, ready=False, in_flight=False):
    """ready 是对时钟、限期、滚动预算、当前基线等重新核对的结果。只是一次派发许可。"""
    return bool(
        state in LIMIT_STATES
        and ready is True
        and in_flight is False
        and (state in {"RUN", "SERVER_HOLD"} or manual is True)
    )


def advance_limit(old, failures, outcome, manual=False, ready=None):
    """只消费已分类的结果。未取得有效结果不能解除暂停。限流截止时间按独立字段取最大值。"""
    if old not in LIMIT_STATES or type(failures) is not int or not 0 <= failures <= 2:
        raise ValueError("LIMIT_STATE")
    if old == "RUN" and failures >= 2:
        raise ValueError("LIMIT_COUNT")
    keep = (old, failures)
    if outcome in NO_SAMPLE:
        return keep
    if outcome in SECURITY_STOP or (
        isinstance(outcome, str) and re.fullmatch(r"HTTP_3[0-9]{2}", outcome)
    ):
        return "SECURITY_HOLD", failures
    if outcome in {"CLOCK_UNTRUSTED", "CLOCK_JUMP", "CLOCK_HOLD"}:
        return ("CLOCK_HOLD", failures) if old in {"RUN", "SERVER_HOLD"} else keep
    if outcome in {"SERVER_WAIT", "SERVER_HOLD"}:
        return ("SERVER_HOLD", failures) if old == "RUN" else keep
    if old != "RUN" and not may_probe(old, manual=manual, ready=ready):
        return keep
    if old == "RUN" and ready is False:
        return keep
    if outcome == "EXIT_CHANGED":
        # A parsed reply proves the provider responded, even when the route
        # must be blocked. This never labels the observation OK or clears a
        # security, clock, manual or unexplained pause.
        return ("RUN", 0) if old in {"RUN", "SERVER_HOLD"} else keep
    if outcome == "OK":
        return "RUN", 0
    count = min(2, failures + 1)
    if old in {"PAUSED", "SECURITY_HOLD", "CLOCK_HOLD"}:
        return old, count
    if count >= 2:
        return "PAUSED", count
    if outcome == "HTTP_429" or old == "SERVER_HOLD":
        return "SERVER_HOLD", count
    return "RUN", count


def resolved_by_pair(first, second, min_seconds=300):
    if first is None or second is None:
        return False
    return bool(
        first.get("good") is True
        and second.get("good") is True
        and first.get("batch")
        and second.get("batch")
        and first["batch"] != second["batch"]
        and first.get("epoch")
        and first["epoch"] == second.get("epoch")
        and first.get("scope")
        and first["scope"] == second.get("scope")
        and second["mono"] - first["mono"] >= min_seconds
    )


@dataclass(frozen=True)
class Decision:
    route: str
    guard: str
    site: str
    environment: str
    tray: str
    route_action: str
    topology: str
    pending_reviews: int
    account: str = "UNVERIFIED"
    launcher_enabled: bool = False


def worst(*values):
    return next(s for s in ("RED", "YELLOW", "GRAY", "GREEN") if s in values)


def decide(x: dict[str, Any], *, independent_time_simulation=False):
    """场景矩阵的界面仲裁层。输入为已经归一、绑定作用域和去重的信号。"""
    red, yellow, missing = [], [], []
    if x["pin"] != "OK":
        (red if x["pin"] == "MISMATCH" else missing).append("PIN")
    if x["proxy"] != "OK":
        (red if x["proxy"] == "CHANGED" else missing).append("PROXY")
    if x["storage"] != "OK" or x["epoch"] != "CURRENT":
        missing.append("NO_CURRENT_EVIDENCE")
    if x["route_latch"] in ("RED", "YELLOW"):
        (red if x["route_latch"] == "RED" else yellow).append("OPEN_INCIDENT")
    if x["clock"] == "RED" and independent_time_simulation is True:
        red.append("CLOCK")
    elif x["clock"] in {"YELLOW", "RED"}:
        yellow.append("CLOCK")
    if x["epoch"] == "CURRENT":
        reports = (x["cf"], x["ipinfo"])
        if "TLS_INVALID" in reports or "EXIT_CHANGED" in reports:
            red.append("TRANSPORT_OR_EXIT")
        countries = [s for s in reports if s in COUNTRIES]
        if len(countries) < 2 or not x["paired"]:
            missing.append("PAIR")
        drift = [s for s in countries if s != x.get("target","US")]
        if len(drift) >= 2 and x["paired"]:
            red.append("DUAL_MISMATCH")
        elif drift:
            yellow.append("SINGLE_MISMATCH")
        if x["flags"] == "UNEXPECTED" or x["asn"] == "CHANGED":
            yellow.append("ATTRIBUTES")
        if x["asn"] == "REQUIRED_MISSING":
            missing.append("ASN")
    guard = {"NA":"NA","REPORTED": "GREEN", "CLOSED": "RED", "UNKNOWN": "GRAY"}[x["guard"]]
    if x["epoch"] != "CURRENT" and guard == "GREEN":
        guard = "GRAY"
    route = "RED" if red else "YELLOW" if yellow else "GRAY" if missing else "GREEN"
    site = {
        "UNTESTED": "GRAY",
        "REVIEW": "YELLOW",
        "DENIED": "RED",
        "RESOLVED": "GRAY",
        "RATE_LIMIT": "YELLOW",
        "REACHABLE_ONLY": "GRAY",
        "SITE_TLS": "RED",
    }[x["site"]]
    topology = {"CANDIDATE": "YELLOW", "UNKNOWN": "GRAY", "NOT_SEEN": "GREEN"}[x["v6"]]
    items = x.get("due_items", [])
    if not isinstance(items, (list, tuple)) or not all(isinstance(i, str) and i.strip() for i in items):
        raise ValueError("DUE_ITEMS")
    pending = len(set(items))
    if x.get("due") is True and not pending:  # 旧情景只知道是否到期
        pending = 1
    environmental = []
    if x["proxy6"] in {"PUBLIC", "UNCLASSIFIED"}:
        environmental.append("YELLOW")
    if x["proxy6"] in {"TIMEOUT", "REFUSED"} or x["clock"] == "UNKNOWN" or x["flags"] == "UNKNOWN":
        environmental.append("GRAY")
    if x["proxy6"] == "TLS_INVALID":
        environmental.append("RED")
    env = worst(*environmental, "GREEN")
    # 可选的未知、未测试站点及环境提示不伪装成线路故障。独立角标始终保留。
    main = [route] if guard=="NA" else [route, guard]
    if site in {"YELLOW", "RED"}:
        main.append(site)
    if env == "RED":
        main.append(env)
    tray = worst(*main)
    action = {"RED": "STOP", "YELLOW": "REVIEW", "GRAY": "WAIT", "GREEN": "CHECKED"}[route]
    return Decision(route, guard, site, env, tray, action, topology, pending)
