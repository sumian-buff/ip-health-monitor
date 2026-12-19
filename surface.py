"""Only this redacted view model is published to the UI and the status file."""

from __future__ import annotations

import datetime as dt
import re

import contract
import incidents
import judgement
from localdata import masked
from sources import BUCKET, targets

COUNTRY = {
    "US": "美国",
    "RU": "俄罗斯",
    "CA": "加拿大",
    "GB": "英国",
    "SG": "新加坡",
    "DE": "德国",
    "IN": "印度",
    "JP": "日本",
    "HK": "香港",
    "CN": "中国",
    "TW": "台湾",
    "AU": "澳大利亚",
    "FR": "法国",
    "NL": "荷兰",
    "KR": "韩国",
    "MY": "马来西亚",
    "VN": "越南",
}
from contract import COUNTRIES
COUNTRY.update(COUNTRIES)
NAMES = {
    "REPUTATION":"IPQuery",
    "CLOUDFLARE": "Cloudflare",
    "CF": "Cloudflare",
    "IPINFO": "IPinfo",
    "IPINFO_PUBLIC": "IPinfo",
    "IPINFO_LITE": "IPinfo Lite",
    "PROXY_V6": "代理 IPv6",
    "GUARD": "Claude 守护",
    "LOCAL": "本机",
}
SIGNAL = {"NA":"未接入","GREEN": "已核验", "RED": "暂缓", "YELLOW": "需复核", "GRAY": "待核验"}
CODES = {
    "WAIT": "等待核验",
    "EXIT_CHANGED": "出口不符",
    "CHANGED": "出口不符",
    "EXPIRED": "已过期",
    "OK": "已核对",
    "TIMEOUT": "请求超时",
    "HTTP_429": "请求限流",
    "HTTP_403": "HTTP 403 拒绝",
    "HTTP_401": "HTTP 401 拒绝",
    "HTTP_OTHER": "HTTP 异常",
    "CHALLENGE": "遇到验证页",
    "FORMAT": "格式不符",
    "TLS_INVALID": "证书异常",
    "REFUSED": "请求被拒",
    "PROXY_REFUSED": "代理拒绝",
    "DNS": "解析失败",
    "CONNECT": "连接失败",
    "UNEXPECTED_REDIRECT": "意外重定向",
    "UNAVAILABLE": "未取得结果",
    "DENIED": "请求被拒",
    "NONE": "尚未采集",
    "TOKEN": "缺少专用凭据",
    "PUBLIC": "发现公网 IPv6",
    "OFF": "已停用",
    "AUTH_INVALID": "凭据不可用",
}
RULES = {
    "SPLIT":"查询目标的规则指向非预期线路",
    "GUARD_CONFIG": "守护配置暂不可读",
    "UNBOUND": "请确认固定出口",
    "GUARD_EXIT": "守护报告的出口与绑定不符",
    "APPROVAL": "批准列表已变，请核对固定出口",
    "PROXY_CHANGE": "代理身份变了，请核对本机设置",
    "PORT_TUN": "守护端口或 TUN 名称变了",
    "SETTINGS": "代理配置变了，请重新核对",
    "BYPASS": "代理例外命中服务，请复核",
    "LOCAL_INCOMPLETE": "本机代理或 TUN 暂未就绪",
    "GUARD": "等待守护报告",
    "NEW_PROBE": "等待守护重新确认出口",
    "STABILIZE": "正在确认网络是否稳定",
    "CLOCK_HOLD": "系统时间变化，请核对后恢复",
    "OK": "固定出口核验",
}
PAUSES = {
    "PAUSED": "连续失败，已暂停",
    "SECURITY_HOLD": "需人工恢复",
    "CLOCK_HOLD": "时间待复核",
    "SERVER_HOLD": "服务端限流",
    "RUN": "自动核验",
}


def short_time(at, full=False):
    if not at:
        return "暂无"
    try:
        return dt.datetime.fromtimestamp(at / 1000).strftime("%m-%d %H:%M:%S" if full else "%H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "时间待确认"


def place(value, compact=False):
    if not value:
        return "未知"
    if re.fullmatch("[A-Z]{2}", value) and value not in ("OK",):
        if compact:
            return value
        return COUNTRY.get(value,contract.COUNTRIES.get(value,value))
    return CODES.get(value, "未核实")


def brief(time_left):
    n = max(0, int(time_left + 0.99))
    if n >= 86400:
        return f"{n // 86400} 天 {n % 86400 // 3600} 时"
    if n >= 3600:
        return f"{n // 3600} 时 {n % 3600 // 60} 分"
    if n >= 60:
        return f"{n // 60} 分 {n % 60} 秒"
    return f"{n} 秒"


def title(x, d, reason, opened, live, cfg, limits, measuring):
    expected=cfg["network"]["country"]
    cf, ip = x["cf"], x["ipinfo"]
    sites = [r for r in opened if r["origin"] == "MANUAL"]
    site = incidents.label(sites[0], cfg) if sites else "站点"
    if reason in ("GUARD_EXIT", "APPROVAL", "PROXY_CHANGE", "SETTINGS", "PORT_TUN"):
        return RULES[reason]
    if "EXIT_CHANGED" in (cf, ip):
        return "固定出口已变，建议暂缓敏感登录"
    if "TLS_INVALID" in (cf, ip):
        return "证书验证失败，已暂停该来源"
    if x["paired"] and cf != expected and ip != expected:
        if cf == ip:
            return f"两处都显示{place(cf)}，建议暂缓敏感登录"
        return "两家均偏离预期，且地区互相矛盾"
    if d.route == "RED":
        cause = next(
            (
                incidents.REASONS.get(r["reason"])
                for r in opened
                if r["subject"] == "ROUTE" and r["severity"] == "RED"
            ),
            None,
        )
        return (cause or "线路异常") + "，等待恢复证据"
    if d.guard == "RED":
        return "Claude 守护报告暂停，请先核对"
    if d.site == "RED":
        return site + " 出现明确地区限制"
    if d.environment == "RED":
        return "代理 IPv6 证书异常，连接已暂停"
    if reason == "CLOCK_HOLD" or any(limits[k]["state"] == "CLOCK_HOLD" for k in ("CF", "IPINFO")):
        return "时间已变化，请确认后重新核验"
    if d.route == "YELLOW":
        for s, v in (("Cloudflare", cf), ("IPinfo", ip)):
            if re.fullmatch("[A-Z]{2}", v) and v != expected:
                return f"{s} 显示{place(v)}，请复核"
        if x["clock"] == "YELLOW":
            offsets = [v["delta"] for v in live.values() if v.get("delta") is not None]
            if (
                cf == ip == expected
                and x["paired"]
                and len(offsets) == 2
                and min(offsets) * max(offsets) > 0
                and abs(offsets[0] - offsets[1]) <= 5
            ):
                drift = round((offsets[0] + offsets[1]) / 2)
                if abs(drift) < 3600:
                    return f"两处均为{place(expected)}，电脑时间疑似{'慢' if drift > 0 else '快'} {abs(drift)} 秒"
            return "系统时间偏差较大，请核对"
        if x["flags"] == "UNEXPECTED":
            return "链路标志异常，请核对"
        if x["asn"] == "CHANGED":
            return "出口网络归属有变化"
        return "上次异常待复核，等待恢复证据"
    if d.site == "YELLOW":
        return (site + " 需要单独复核") if sites else RULES["BYPASS"]
    if reason != "OK":
        return RULES.get(reason, "等待本机核验")
    if d.route == "GRAY":
        if measuring:
            return "正在核对出口与地区"
        if x["asn"] == "REQUIRED_MISSING":
            return "尚未取得预期 ASN"
        for bucket in ("CF", "IPINFO"):
            if limits[bucket].get("blocked"):
                return NAMES[bucket] + " 已暂停，请复核来源"
        return "等待同一轮的两处地区记录"
    if d.guard == "GRAY":
        return RULES["GUARD"]
    return "固定出口一致，两处均显示"+place(expected)


def model(frame, pin, local, g, limits, opened, last_good, measuring, first_good, remaining):
    x, d, live = judgement.view(frame, opened)
    cfg = frame["cfg"]
    reason = frame["reason"]
    headline = title(x, d, reason, opened, live, cfg, limits, measuring)
    issues = [{k: v for k, v in r.items() if k not in ("ip_key", "scope_key")} for r in opened]
    for r in issues:
        r["label"] = incidents.label(r, cfg)
    series = []
    for s in targets(cfg):
        bucket = BUCKET[s]
        row = live.get(s, {})
        kind = row.get("kind", "WAIT")
        limit = limits[bucket]
        last = frame["samples"].get(s, {})
        stale = bool(last and not row)
        if kind == "WAIT" and stale:
            kind = "EXPIRED"
        if limit.get("token"):
            kind = "TOKEN"
        val = row.get("country") if kind == "OK" else kind
        if s == "PROXY_V6" and kind == "OK":
            val = "PUBLIC"
        if kind == "EXIT_CHANGED":
            value = "换线 · " + place(row.get("country"))
        else:
            value = place(val)
        if kind == "WAIT" and limit["blocked"]:
            value = "已暂停"
        color = (
            "RED"
            if kind in ("EXIT_CHANGED", "TLS_INVALID")
            else "GREEN"
            if val == cfg["network"]["country"]
            else "YELLOW"
            if kind == "OK"
            else "GRAY"
        )
        if (
            kind == "OK"
            and s != "PROXY_V6"
            and val != cfg["network"]["country"]
            and x["paired"]
            and cfg["network"]["country"] not in (x["cf"], x["ipinfo"])
        ):
            color = "RED"
        if row.get("previous") and row.get("country") != row.get("previous"):
            change = f"{row['previous']} → {row['country']}"
        elif row.get("country") and not row.get("previous") and kind == "OK":
            change = "首次观测 " + row["country"]
        else:
            change = ""
        series.append(
            dict(
                source=s,
                round=(row.get("batch") or b"").hex()[:8] if isinstance(row.get("batch"),bytes) else "",
                previous=row.get("previous"),
                bucket=bucket,
                name=NAMES[s],
                kind=kind,
                color=color,
                value=value,
                change=change,
                expires=row.get("expires", 0),
                last_good=last_good.get(s),
                remaining=remaining.get(bucket),
                limit=limit,
                **{
                    k: row.get(k)
                    for k in (
                        "captured",
                        "country",
                        "asn",
                        "colo",
                        "warp",
                        "gateway",
                        "delta",
                        "elapsed",
                        "masked",
                        "seen_alias",
                        "previous_ms",
                        "http_status",
                    )
                },
            )
        )
    addr = pin["masked"] if pin else "尚未绑定"
    compact = [(s["country"] if s["kind"] == "OK" else s["value"]) for s in series[:2]]
    middle = f"{addr}   ·   Cloudflare {compact[0]}   ·   IPinfo {compact[1]}"
    change = next((r for r in live.values() if r["kind"] == "EXIT_CHANGED"), None)
    if change:
        middle = f"{addr} → {change['masked']}   ·   新出口{place(change.get('country')) if change.get('country') else '地区未知'}"
    if reason == "GUARD_EXIT" and g.get("seen"):
        middle = addr + " → " + masked(g["seen"]) + "   ·   守护出口不符"
    dates = [s["captured"] for s in series[:2] if s["captured"]]
    if dates:
        a = "本轮 " + short_time(max(dates)) if x["paired"] else "最近观测 " + short_time(max(dates))
    else:
        a = "等待新证据" if not pin else "仅核查指定代理"
    affected = next((r for r in issues if r["origin"] == "MANUAL"), None)
    if affected:
        a = f"{affected['label']} · {incidents.BINDING[affected['binding']]}"
    foot = a + "   ·   各站登录未验证"
    return dict(
        cfg=cfg,
        x=x,
        colors=vars(d),
        issues=issues,
        series=series,
        measuring=measuring,
        text=(headline, middle, foot),
        address=addr,
        alias=pin["alias"] if pin else None,
        pin=bool(pin),
        rev=pin["rev"] if pin else 0,
        accepted=pin["accepted"] if pin else None,
        reason=reason,
        epoch=frame["epoch"].hex()[:12],
        last_probe=g.get("probe", 0) // 10000,
        guard_expires=g.get("expires", 0),
        identity=g.get("identity"),
        recovery=bool(first_good),
        local={
            k: local.get(k)
            for k in (
                "system",
                "system_display",
                "code",
                "tun",
                "connected",
                "listener",
                "v6",
                "port",
                "tun_alias",
                "bypass",
                "status",
            )
        },
        due=frame["due"],
    )
