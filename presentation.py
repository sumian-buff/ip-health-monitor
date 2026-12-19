"""共用三行摘要。输入只含已核定的白名单字段、出口别名和展示用时间。"""

from contract import decide


def summary(
    x,
    *,
    label="A",
    changed_label="B",
    new_country=None,
    affected="站点",
    time_text="待核验",
    future=False,
    pending_text="",
):
    d = decide(x, independent_time_simulation=future)
    invalid = x["epoch"] != "CURRENT"
    both = (x["cf"], x["ipinfo"])
    changed = not invalid and "EXIT_CHANGED" in both
    if x["pin"] == "MISMATCH":
        action = "批准名单变了，暂缓使用这条线路"
    elif x["proxy"] == "CHANGED":
        action = "代理设置变了，请先核对"
    elif changed:
        action = "固定出口已更换，建议暂缓敏感登录"
    elif "TLS_INVALID" in both and not invalid:
        action = "证书验证失败，暂停该连接"
    elif d.route == "RED":
        if x.get("route_latch") == "RED":
            action = "上次异常还未解除，请先复核"
        elif x["clock"] == "RED" and future:
            action = "独立时源均报告严重偏差"
        elif both[0] == both[1] == "RU":
            action = "两处都显示俄罗斯，建议暂缓敏感登录"
        else:
            action = "两处地区记录均不符合预期"
    elif d.guard == "RED":
        action = "Claude 守护报告暂停，请先核对"
    elif d.site == "RED":
        action = affected + " 出现明确限制或连接异常"
    elif d.environment == "RED":
        action = "代理 IPv6 证书异常，暂停该连接"
    elif d.route == "YELLOW":
        if x["clock"] in ("YELLOW", "RED"):
            action = "时间偏差较大，建议复核"
        elif x["flags"] == "UNEXPECTED":
            action = "发现意外链路标志，请核实"
        elif x["asn"] == "CHANGED":
            action = "网络归属变了，建议复核"
        elif x["route_latch"] == "YELLOW":
            action = "上次异常待复核，等待恢复证据"
        else:
            action = "地区记录存在差异，建议先复核"
    elif d.site == "YELLOW":
        action = affected + " 需要单独复核"
    elif x["pin"] != "OK":
        action = "请确认首次使用的固定出口"
    elif x["storage"] != "OK":
        action = "本地记录不可用，检查已暂停"
    elif invalid:
        action = "网络正在重新确认"
    elif d.guard == "GRAY":
        action = "等待 Claude 守护的新状态"
    elif d.route == "GRAY":
        action = "还缺核验证据，请稍候"
    else:
        action = "已查网络指标正常"

    def signal(v):
        return {
            "US": "美国",
            "RU": "俄罗斯",
            "SG": "新加坡",
            "CN": "中国",
            "TLS_INVALID": "证书异常",
            "EXIT_CHANGED": "换线",
            "TIMEOUT": "超时",
            "HTTP_429": "限流",
            "HTTP_403": "已拒绝",
        }.get(v, v if isinstance(v, str) and len(v) == 2 else "待核对")

    if x["pin"] != "OK" or invalid:
        middle = "当前出口未核实　·　此前地区记录已失效"
    elif changed:
        place = "地区未知" if not new_country else "显示" + signal(new_country)
        middle = f"出口 {label} → {changed_label}　·　新出口{place}"
    else:
        middle = f"出口 {label}　·　Cloudflare {signal(both[0])}　·　IPinfo {signal(both[1])}"
    if d.site in ("YELLOW", "RED"):
        scope = affected
    elif d.guard != "GREEN":
        scope = "Claude 守护"
    elif d.route != "GREEN":
        scope = "固定线路"
    else:
        scope = "公开来源"
    detail = scope + "　·　" + time_text
    if d.pending_reviews:
        detail += "　·　待复核 " + str(d.pending_reviews)
    if pending_text:
        detail += "　·　" + pending_text
    return (action, middle, detail)
