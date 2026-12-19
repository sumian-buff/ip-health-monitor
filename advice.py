"""Reason-specific, user-readable advice. No I/O, no indication of account eligibility."""
from dataclasses import dataclass
from surface import CODES, RULES, SIGNAL, place, short_time
from incidents import REASONS


@dataclass(frozen=True)
class Advice:
    label: str
    line: str
    why: str
    action: str
    clear: str
    button: str = "查看变化记录"
    target: str = "history"


def plain_group(m):
    series = m.get("series", [])[:2]
    return bool(
        m.get("x", {}).get("paired")
        and len(series) == 2
        and all(s["kind"] == "OK" and s.get("country") == m.get("x",{}).get("target","US") for s in series)
    )


def time_note(m):
    state = m.get("clock_service", {})
    if state.get("mode") == "disabled":
        msg = "本机 Windows 自动校时已停用。"
    elif state.get("mode") == "off":
        msg = "自动校时服务未运行。"
    elif state.get("mode") == "on":
        msg = "本机已启用自动校时，仍需检查上次同步是否成功。"
    else:
        msg = "请检查上次成功同步时间。"
    if state.get("pacific"):
        msg += " 本机为太平洋时区，校准秒数无需更换时区。"
    return msg


def _guidance(m):
    if "colors" not in m:
        return Advice("监测暂停", "本地数据不可用", "程序无法确认设置或记录的完整性。",
                      "先检查磁盘空间和应用权限，再在主窗口点「重试」。不要删除历史库。",
                      "重新读取成功后，会按当前网络重新核验。", "打开主窗口", "overview")
    c, x, why = m["colors"], m["x"], m["reason"]
    issues, series = m["issues"], m["series"]
    seen = {r["reason"] for r in issues if r["origin"] == "AUTO"}
    sites = [r for r in issues if r["origin"] == "MANUAL"]
    first = m.get("recovery")
    good = plain_group(m)
    label = SIGNAL[c["tray"]]
    clear = "同一网络连续两轮合格，相隔至少 5 分钟，才能解除这项提醒。"
    if first:
        clear = "已通过第 1 轮。保持同一网络，至少间隔 5 分钟后再通过 1 轮。"
    clear += " 其他未解决的问题仍会单独提示。"
    if m.get("stalled"):
        return Advice("等待更新", "状态已过期", "刚刚切换网络、从睡眠恢复或后台未及时更新。",
                      "等新一轮检查完成。长时间不更新时，从托盘退出后再打开程序。", "收到新鲜的本机和网络证据后重新判断。", "查看概览", "overview")
    if not m.get("pin"):
        return Advice("待绑定", "请确认固定出口", "还没有本机确认的固定出口。",
                      "核实批准的地址、美国地区和代理地址，再确认绑定。", "完成绑定后才会开始外部查询。", "确认出口", "bind")
    if why in {"GUARD_EXIT", "APPROVAL", "PROXY_CHANGE", "SETTINGS", "PORT_TUN"} or any(
        s["kind"] == "EXIT_CHANGED" for s in series[:2]
    ):
        return Advice("暂缓登录", "固定出口有变化", m["text"][0] + "。即使新地址也显示美国，仍属于换线。",
                      "先核对代理节点、TUN 与批准列表。临时换线请换回原出口。只有主动更换长期出口才重新绑定。",
                      clear, "核对本机连接", "network")
    tls = next((i for i,s in enumerate(series) if s["kind"] == "TLS_INVALID" or
                (s["limit"].get("reason") == "TLS_INVALID" and s["limit"]["blocked"])), None)
    if tls is not None:
        return Advice("连接暂停", "证书校验失败", series[tls]["name"] + " 的加密连接未能通过证书验证。",
                      "请先核对电脑日期和时间、网络与证书，不要关闭校验。排除问题后进来源详情恢复。",
                      "该来源须成功完成一次受限核验。线路事件还需满足两轮恢复要求。", "查看来源详情", f"source{tls}")
    countries = [s["country"] for s in series[:2] if s["kind"] == "OK" and s["country"] != x.get("target","US")]
    if len(countries) == 2 and x["paired"]:
        return Advice("暂缓登录", "两处均非美国", m["text"][0] + "。",
                      "先不要用这条线路登录敏感服务。核对出口历史，确认是地址变化还是同一地址的定位改变。",
                      clear)
    if c["route"] == "RED":
        return Advice("暂缓登录", "恢复中 1 / 2" if first else "线路异常待复验",
                      m["text"][0] + "。现在的单次正常结果不足以解除之前的红灯。",
                      "核对本次是否还是原来的出口。检查来源详情，排除异常后等下一轮或手动核验。", clear)
    if c["guard"] == "RED":
        return Advice("Claude 暂停", "守护身份不符" if m["identity"] == "mismatch" else "守护报告暂停",
                     "Claude 守护报告暂停或身份异常。这不代表 IP 被改判为俄罗斯。",
                     "先暂停使用受影响的 Claude 客户端。短暂波动可稍候，持续暂停时查看守护、代理和 TUN 状态。请保留原保护。",
                     "新的有效报告确认恢复后，这一项会自动解除。", "查看本机详情", "network")
    if c["site"] == "RED" and sites:
        site = next((r["label"] for r in sites if r["severity"] == "RED"), sites[0]["label"])
        return Advice("站点受限", site, f"人工记录显示 {site} 明确拒绝该地区。其他站点仍独立判断。",
                     "先暂停该站操作，核实当时出口及原文。普通验证码、403 或语言变化都不足以确认地区受限。",
                     "取得新证据后，在人工复核中选中该事件并结案。", "去人工复核", "review")
    if c["environment"] == "RED" and len(series) > 2:
        return Advice("连接暂停", "IPv6 证书异常", "可选的代理 IPv6 核验存在证书异常。", "核对时间、网络与证书，在详情中恢复该来源。",
                      "通过新的有效核验后重新判断。", "查看 IPv6 详情", "source2")
    if countries:
        country = place(countries[0])
        return Advice("地区待核", f"一处显示{country}" if len(countries)==1 else "等待同轮复核",
                      "两家定位未能共同确认美国。单一来源不代表所有网站的判断。",
                      "核对两张来源卡片与同一出口历史。两处地区若都改变，先暂缓敏感登录。",clear)
    if why in {"GUARD_CONFIG", "LOCAL_INCOMPLETE", "BYPASS"} or x["proxy"] != "OK":
        return Advice(label, "请检查代理和 TUN", RULES.get(why, "还不能核实本机连接") + "。",
                      "先确认原代理、TUN 和守护已启动。核对监听端口及代理例外，不要关闭保护或改用直连。",
                      "配置与原绑定匹配、守护报告有效后才会重新检测。", "查看本机详情", "network")
    blocked = [(i, s) for i, s in enumerate(series[:2]) if s["limit"]["blocked"]]
    for i, s in blocked:
        l = s["limit"]
        if l["state"] == "CLOCK_HOLD" and not l.get("token"):
            continue
        name = s["name"]
        cause = CODES.get(l["reason"], "上次请求未完成")
        if l.get("token"):
            return Advice("来源暂停", name, "IPinfo Lite 缺少可用的专用凭据。", "在设置中核对查询凭据，或确认改用匿名版。不要填写 AI 密钥。",
                          "通过该来源的有效核验后重新判断。", "打开设置", "settings")
        return Advice(label, name + " 暂停", f"{name} 暂停。上次尝试为「{cause}」。不能据此判断账号被封。",
                      "先核对网络和来源详情。排除问题并到达最早可重试时间后，点「恢复该来源」。",
                      "必须取得有效响应，断网、跳过或点已读都无法解除。", "查看来源详情", f"source{i}")
    if why == "CLOCK_HOLD" or any(s["limit"]["state"] == "CLOCK_HOLD" for _,s in blocked):
        return Advice("需复核", "校时后待复验", "电脑时间发生跳变或来源等待期异常，旧核验已撤销。",
                      "先核对电脑时间。确认时间正确后点「已校时，复验」。若有服务器等待期限，需等到指定时间。",
                      "每家通过一次有效试探才恢复。若已有时差事件，还要等待两轮合格结果。", "已校时，复验", "clock")
    if m.get("recovery") and c["route"] in {"YELLOW","RED"}:
        return Advice(label, "恢复中 1 / 2", "首轮恢复核验已通过，原异常保留到下一轮确认。", "保持联网。可等自动检测，或在冷却结束后点「立即核验」。",
                      clear, "立即核验", "refresh")
    if x["clock"] == "YELLOW" or ("CLOCK" in seen and x["clock"] != "GREEN"):
        ds = [s["delta"] for s in series[:2] if s.get("delta") is not None]
        line = "请核对电脑时间"
        if good and len(ds)==2 and min(ds)*max(ds)>0 and abs(ds[0]-ds[1])<5:
            offset = round(sum(ds)/2)
            if 0 < abs(offset) < 3600:
                line = f"时钟{'慢' if offset>0 else '快'}约 {abs(offset)} 秒"
        note = ("两家都确认固定出口在美国。" if good else "当前尚缺同轮的两份美国证据。")
        return Advice("美国 · 复核" if good else "时间待核", line,
                      note + "网页时间与本机相差超过 30 秒，或此前时差仍待排除。HTTP 时间仅供估算。",
                      time_note(m) + " 打开「日期和时间」，确认自动设置时间并检查同步结果。校时后按提示复验。",
                      "每轮两处时间估计都回到 ±30 秒内。" + clear, "打开日期和时间", "time")
    if c["route"] == "YELLOW":
        why_text = "、".join(REASONS.get(i["reason"], "线路异常") for i in issues if i["subject"]=="ROUTE")
        return Advice(label, "线路待核对", why_text or m["text"][0],
                      "先核对 IPinfo 的 AS 号、Cloudflare 的 WARP 与 Gateway 标志、原出口和历史记录。不要为了消除提醒更改绑定。",clear)
    if sites or c["site"] == "YELLOW":
        return Advice("站点待核", sites[0]["label"] if sites else "存在代理例外",
                      "人工记录中的地区或信誉有异常。" if sites else "服务域名可能命中了代理例外。",
                      "仅复核对应站点。请先确认当时的实际出口，再依据新证据处理。",
                      "人工异常需选择具体事件并结案。代理例外需核实本机配置。", "去人工复核" if sites else "查看本机详情", "review" if sites else "network")
    if c["tray"] == "GREEN":
        t=max(s["captured"] or 0 for s in series[:2])
        return Advice("美国 · 正常", "核验于 " + short_time(t)[:5],
                      "固定出口和两家公开定位符合预期，当前所需的本机与守护检查通过。",
                      "可按需复核特定站点。绿灯无法预知 ChatGPT、Claude、Gemini 或其他网站的私有判断。",
                      "无需手动处理。切网、唤醒或证据过期时会撤销绿灯，等待新结果。","查看概览","overview")
    if why in ("GUARD", "NEW_PROBE","STABILIZE") or c["guard"]=="GRAY":
        return Advice("等待核验", "等待守护新报告", "开机、唤醒或守护报告暂缺时，会先撤销绿色状态。",
                      "保持原代理与 TUN 运行，稍等下一份报告。长时间没有更新时查看「本机详情」。",
                      "拿到有效报告和同一轮出口观测后重新判断。", "查看本机详情", "network")
    for i,s in enumerate(series[:2]):
        if s["limit"]["state"] == "SERVER_HOLD" or s["limit"]["count"]>=s["limit"]["cap"]:
            return Advice("等待核验", "请求限流中", s["name"]+" 正在等待冷却、服务器期限或额度释放。",
                          "查看最早可重试时间。连续点击不会提前放行。", "到期后自动安排，完整核验前保持等待。", "查看来源详情", f"source{i}")
        if s["kind"] not in ("OK","WAIT"):
            return Advice("等待核验", CODES.get(s["kind"],"等待来源"), s["name"]+" 当前没有新鲜的合格结果。",
                          "查看来源详情，核对代理和连接情况。超时不能说明发生了地区改判。", "下一轮两家同批回显正常后重新判定。", "查看来源详情", f"source{i}")
    return Advice("核验中" if m["measuring"] else "等待核验", "正在核对出口" if m["measuring"] else "等待同轮双源",
                  "还需要同一轮、同一出口的两份有效结果。", "启动或切网后请稍候。可在概览查看等待时间和两个来源。",
                  "两家在 90 秒内完成同轮核验且其他所需项目正常后，主灯可恢复绿色。", "查看概览", "overview")


def guidance(m):
    e=m.get("enhanced")
    if not e or m.get("stalled") or "colors" not in m:return _guidance(m)
    if not m["pin"]:
        return Advice("仅观察" if e["observer_on"] else "待绑定","未确认固定出口",m["text"][0]+"。没有固定基准，不能为终端放行。",
                      "需要长期监测时，先打开代理，选择你的常用线路。","确认预期国家和地址并保存后，才会按固定线路判断。","设置线路","bind")
    c=m["colors"]
    guard=e.get("shield",{})
    if guard.get("enabled") and c["route"]!="RED" and guard["state"]!="LINE":
        state=guard["state"]
        if state in ("OPEN","IDLE") and c["tray"]=="GREEN" and c["guard"]=="GREEN":
            line="仅放行指定代理" if state=="OPEN" else "已拦截 · 启动再核验"
            return Advice("保护中" if state=="OPEN" else "保护待命",line,
                 guard["action"]+" 已识别 "+str(guard["count"])+" 个程序。",
                 guard.get("hint","无需操作。可在管理页提前核验，避免第一次连接等待。"),
                 "只保护已识别的本机程序。浏览器与其他子工具需单独判断。",
                 "管理 Claude 保护","shield")
        if state not in ("OPEN","IDLE"):
            wait=guard.get("remaining",0)
            return Advice("Claude 暂停" if c["guard"]=="RED" else "Claude 核验",
                guard["title"],guard["action"],
                ("约 "+str(wait)+" 秒后再试。") if wait else "保持已确认的线路。若需要调整，打开下方的管理页。",
                "待服务、代理身份和出口重新核实后才允许访问指定端口。","管理 Claude 保护","shield")
    if m["reason"]=="SPLIT":
        return Advice("线路暂停","查询分流异常","规则显示至少一项核验会绕开预期代理或被拒绝。已停止该轮请求。",
          "核对代理规则，恢复原线路。","规则和本地连接符合要求后自动继续。","查看分流","details")
    if e["hard"] and c["route"]!="RED" and c["guard"]!="RED":
        import incidents,audit
        site=e["hard"][0]
        name=incidents.names(m["cfg"]).get(site,site)
        rule=e["audit"]["items"][site]
        return Advice("先暂停此项",name+" 分流异常",name+" · "+audit.NAMES.get(rule["code"],"分流异常")+"。只影响列出的目标。",
            "先不要使用受影响的工具。检查代理中对应的规则和出口。","本机规则更新并重新核对后自动刷新。","查看分流","details")
    if m.get("recovery") and c["guard"]!="RED" and m['x']['paired'] and plain_group(m):
        from time import time
        t=short_time(1000*(time()+max(s.get('remaining') or 0 for s in m["series"][:2])))[:5]
        return Advice("恢复中 1 / 2","最早 "+t+" 复查","原来的异常还需要第 2 轮正常结果才能解除。",
            "不用操作。请保持原线路，最早 "+t+" 自动复查，期间暂缓受影响的操作。","两轮合格结果需相隔至少 5 分钟，切网或再次异常会重新计算。","","overview")
    if e['db_drift'] and c['route']=="GREEN" and c["site"] not in ("RED","YELLOW") and c["guard"] in ("GREEN","NA"):
        return Advice("地区待核","离线库有分歧","在线地区符合预期，本机国家库显示不同地区。离线记录可能滞后。",
            "可先核对库日期及来源。需要反馈时复制脱敏说明。","同一地址经更新的国家库核对一致后，分歧自动解除。","查看来源与日期","details")
    if not e["guarded"] and m["x"]["proxy"]!="OK" and c["route"]!="RED":
        return Advice("等待代理","打开你的代理","原来确认的本地代理尚未就绪。","打开代理，确认本地监听端口仍然可用。无需开启系统代理或安装 Claude。","准备好后自动继续。","查看本机详情","network")
    for i,s in enumerate(m['series'][:2]):
        lim=s['limit']
        if lim['state']=="PAUSED" and lim.get("retry_at") and lim.get("retry_n") and c['tray']!="RED":
            t=short_time(max(lim["next"],lim['retry_at']),True)
            return Advice("等待复查",s["name"]+" 暂时失败","短暂连接问题，不足以说明地区改变。",
                 "不用操作。最早 "+t+" 自动复查。","其他来源独立检查。安全暂停需要确认。","查看来源详情",f"source{i}")
    a=_guidance(m)
    target=place(m["cfg"]["network"]["country"])
    def localized(value):
        value=value.replace("美国",target)
        if not e["guarded"]:value=value.replace("本机与守护检查","本机检查").replace("、TUN 与批准列表","与端口").replace("原代理、TUN 和守护","原代理").replace("、守护报告有效","")
        return value
    return Advice(*(localized(v) for v in (a.label,a.line,a.why,a.action,a.clear,a.button,a.target)))
