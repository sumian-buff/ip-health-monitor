"""Native overview, status details and manual workflow pages."""

from __future__ import annotations

import copy
import time

import dialogs
import ui4
import incidents
import surface as sf
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHeaderView,
    QLineEdit,
    QSizePolicy,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)
from style import (
    P,
    badge,
    box,
    btn,
    card,
    divider,
    lab,
    row,
    scroll,
    status_pix,
)


def value_line(layout, left, right, role=""):
    b = row(gap=14)
    name = lab(left, "muted")
    name.setFixedWidth(121)
    b.addWidget(name, 0, Qt.AlignmentFlag.AlignTop)
    b.addWidget(lab(right, role, True), 1)
    layout.addLayout(b)


def time_remaining(expiry):
    return (
        sf.brief(expiry - time.monotonic()) if expiry and expiry > time.monotonic() else "暂无有效证据"
    )


def inspect_source(ui, index):
    model = ui.model
    if index >= len(model["series"]):
        return
    s = model["series"][index]
    limit = s["limit"]
    d = dialogs.Panel(ui, s["name"] + " 核验详情", "本次请求只代表通过已确认代理抵达该来源的路径。", 515)
    b = d.body
    summary = s["value"]
    if s["kind"] == "OK" and s["country"]:
        summary += "  " + s["country"]
    value_line(b, "本次结果", summary, "strong")
    value_line(
        b, "关联出口", s["masked"] or (model["address"] if s["kind"] == "OK" else "本次未取得有效回显")
    )
    value_line(b, "观测时间", sf.short_time(s["captured"], True))
    if s.get("http_status"):
        value_line(b, "响应", f"HTTP {s['http_status']}    ·    {s.get('elapsed') or 0} 毫秒")
    if s["source"] != "PROXY_V6":
        value_line(b, "上次符合预期", sf.short_time(s["last_good"], True))
        if s["change"]:
            value_line(
                b,
                "历史比较",
                s["change"]
                + "    "
                + (sf.short_time(s["previous_ms"], True) if s["previous_ms"] else ""),
            )
        if s["source"] == "CLOUDFLARE" and s["kind"] == "OK":
            value_line(
                b, "链路标志", f"WARP  {s['warp'] or '未知'}    Gateway  {s['gateway'] or '未知'}"
            )
            value_line(b, "接入机房", s["colo"] or "未提供")
        if s["source"].startswith("IPINFO"):
            value_line(b, "网络归属", f"AS{s['asn']}" if s["asn"] else "未提供")
        value_line(
            b,
            "时间偏差",
            f"{s['delta']:+.1f} 秒（HTTP 估计）" if s["delta"] is not None else "本轮无合格样本",
        )
    value_line(b, "剩余有效期", time_remaining(s["expires"]))
    b.addWidget(divider())
    state = sf.PAUSES[limit["state"]]
    if limit["clock"]:
        state = "时钟或超长期限待确认"
    if limit.get("token"):
        state = "需要 IPinfo Lite 专用凭据"
    value_line(b, "调度状态", state)
    if limit["reason"] not in ("NONE", "OK"):
        value_line(b, "上次尝试", sf.CODES.get(limit["reason"], "未完成"))
    value_line(
        b, "24 小时用量", f"{limit['count']} / {limit['cap']} 次    ·    连续失败 {limit['failures']} 次"
    )
    allowed = sf.short_time(limit["next"], True) if limit["next"] > time.time() * 1000 else "冷却已结束"
    value_line(b, "最早可重试", allowed)
    if limit["server"] and limit["server"] > time.time() * 1000:
        value_line(b, "服务端等待至", sf.short_time(limit["server"], True))
    if limit["blocked"] and not limit.get("token"):
        b.addWidget(
            lab(
                "请先核对系统时间、证书或连接问题。恢复只安排一次受限核验，成功前仍会暂停。",
                "muted",
                True,
            )
        )

        def resume():
            if dialogs.confirm(
                d,
                "恢复 " + s["name"],
                "我已核对时间和网络环境，允许按原代理和限流要求试探一次。",
                "恢复该来源",
            ):
                ui.engine.post("trial", bucket=s["bucket"])
                d.accept()

        d.actions("恢复该来源", resume)
    else:
        d.actions("关闭", back=None)
    d.fit()
    d.exec()


def inspect_network(ui):
    m = ui.model
    l = m["local"]
    d = dialogs.Panel(
        ui,
        "本机环境与守护",
        "这里显示当前代理和 Claude 保护状态。网站的实际路由仍需单独确认。",
        521,
    )
    b = d.body

    def name(v):
        return {"OK": "匹配", "CHANGED": "已改变"}.get(v, "未核实")

    value_line(b, "已确认代理", m["cfg"]["network"]["proxy_url"].removeprefix("http://"))
    value_line(b, "当前系统代理", l.get("system_display") or "未读取")
    value_line(b, "监听进程", ((m.get("enhanced",{}).get("owner") or "本机代理")+" · " if l.get("listener") == "OK" else "") + name(l.get("listener")))
    value_line(
        b, "TUN 网卡", (l.get("tun_alias") or "未知") + " · " + ("已启用" if l.get("tun") else "未就绪")
    )
    value_line(b, "Claude Code", name(l.get("code")) + " · 根据本机代理配置推断")
    if l.get("bypass"):
        value_line(b, "例外规则命中", "、".join(incidents.STANDARD.get(k, k) for k in l["bypass"]))
    b.addWidget(divider())
    shield=m.get("enhanced",{}).get("shield",{})
    if shield.get("enabled"):
        value_line(b,"Claude 保护",shield["title"])
        value_line(b,"登记范围",ui4.coverage(shield))
        value_line(b,"已登记文件",str(shield["count"])+" 个（含辅助程序）" if shield["count"] else "待核实")
        b.addWidget(lab(shield["action"],"muted",True))
        if shield.get("hint"):b.addWidget(lab(shield["hint"],"muted",True))
        b.addWidget(btn("管理 Claude 保护",lambda: (d.accept(),ui4.settings(ui))))
    else:
        value_line(b,"守护报告",{"NA":"通用模式 · 未接入","GREEN":"正常","RED":"暂停或身份不符","GRAY":"待确认"}[m["colors"]["guard"]])
    value_line(b, "最近出口探测", sf.short_time(m["last_probe"], True))
    today = [v for v in m["history"]["interruptions"] if v["at"] >= time.time() * 1000 - 86400000]
    n = ("至少 " if len(today) >= 250 else "") + str(len(today)) + " 次"
    value_line(b, "近 24 小时暂停", n + "（按监测期间的记录）")
    b.addWidget(
        lab("朋友版按用户和程序路径限制出站。浏览器和未列出的工具不在范围内。" if shield.get("enabled") else "独立守护报告持续暂停 5 秒时会弹出通知，身份不符则立即通知。", "muted", True)
    )
    value_line(
        b,
        "进程身份",
        {"verified": "已核对本机服务和过滤规则" if shield.get("enabled") else "三个进程的路径与启动时间匹配", "mismatch": "与报告不符"}.get(
            m["identity"], "未独立核实"
        ),
    )
    value_line(
        b,
        "IPv6 选路",
        {"CANDIDATE": "存在潜在旁路，未证实泄漏", "NOT_SEEN": "本次未发现候选", "UNKNOWN": "审计不完整"}[
            m["x"]["v6"]
        ],
    )
    b.addWidget(
        lab(
            "只读本机路由表，不做直连探测。守护报告只适用于其覆盖范围，不说明浏览器或其他程序的出口。",
            "muted",
            True,
        )
    )
    d.actions("关闭", back=None)
    d.fit()
    d.exec()


class SourceTile(QFrame):
    def __init__(self, ui, index):
        super().__init__()
        self.setObjectName("card")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(1)
        self.index = index
        self.ui = ui
        b = box(self, pad=(19, 15, 16, 15), gap=8)
        top = row()
        self.name = lab("", "lead")
        top.addWidget(self.name)
        top.addStretch()
        top.addWidget(btn("详情", lambda: inspect_source(ui, index), "link", "right"))
        b.addLayout(top)
        line = row(gap=10)
        self.country = lab()
        self.detail = lab("", "muted", True)
        line.addWidget(self.country)
        line.addWidget(self.detail, 1)
        b.addLayout(line)
        self.time = lab("", "muted", True)
        b.addWidget(self.time)

    def render(self, m):
        s = m["series"][self.index]
        limit = s["limit"]
        self.name.setText(s["name"])
        country = s["country"]
        value = s["value"] + ("   " + country if country and s["kind"] == "OK" else "")
        badge(self.country, value, s["color"])
        if s["kind"] == "OK":
            caption = "出口一致"
            if s["change"] and "→" in s["change"]:
                caption = s["change"]
            elif s["asn"]:
                caption += "   ·   AS" + str(s["asn"])
            elif s["colo"]:
                caption += "   ·   " + s["colo"] + " 机房"
        elif s["kind"] == "EXIT_CHANGED":
            caption = s["masked"] or "新出口"
        elif limit["blocked"]:
            caption = sf.CODES.get(limit["reason"], "等待恢复")
        elif limit["state"] == "SERVER_HOLD":
            caption = "按服务端要求等待"
        elif m["measuring"]:
            caption = "正在请求"
        elif s["remaining"] > 0:
            caption = "冷却中"
        else:
            caption = "等待新证据"
        self.detail.setText(caption)
        if s["captured"]:
            when = sf.short_time(s["captured"])
            if s["expires"] > time.monotonic():
                mins = max(1, int((s["expires"] - time.monotonic()) / 60 + 0.99))
                txt = f"{when}  观测    ·    有效期剩余 {mins} 分钟"
            else:
                txt = when + "  观测"
        elif limit["blocked"]:
            txt = "请在详情中核对并恢复该来源"
        elif s["remaining"] > 0:
            txt = sf.brief(s["remaining"]) + "后可再次自动核验"
        else:
            txt = "尚无当前网络的地区记录"
        self.time.setText(txt)


class Overview(QWidget):
    def __init__(self, ui):
        super().__init__()
        self.ui = ui
        b = box(self, pad=(24, 20, 24, 16), gap=15)
        summary, self.s = card((21, 18, 21, 19), 10)
        self.summary = summary
        h = row(gap=16)
        self.mark = lab()
        self.mark.setFixedSize(57, 57)
        h.addWidget(self.mark, 0, Qt.AlignmentFlag.AlignTop)
        mid = box(gap=7)
        self.head = lab("正在读取本机状态", "hero", True)
        self.middle = lab("", "", True)
        self.bottom = lab("", "muted", True)
        mid.addWidget(self.head)
        mid.addWidget(self.middle)
        mid.addWidget(self.bottom)
        h.addLayout(mid, 1)
        self.action = btn("立即核验", self.refresh, "main", "refresh")
        self.action.setMinimumWidth(110)
        controls = box(gap=6)
        controls.addWidget(self.action)
        self.fix = btn("怎么处理",ui.show_advice)
        controls.addWidget(self.fix)
        controls.addStretch()
        h.addLayout(controls)
        self.s.addLayout(h)
        b.addWidget(summary)
        r = row(gap=14)
        self.sources = [SourceTile(ui, i) for i in range(2)]
        for tile in self.sources:
            r.addWidget(tile, 1)
        b.addLayout(r)
        f, content = card((19, 13, 16, 15), 10)
        top = row()
        top.addWidget(lab("本机与应用", "lead"))
        top.addStretch()
        top.addWidget(btn("遇到异常了",lambda: ui4.quick(ui),"link"))
        top.addWidget(btn("增强检查",lambda: ui4.details(ui),"link"))
        top.addWidget(btn("本机详情", lambda: inspect_network(ui), "link", "right"))
        content.addLayout(top)
        self.rows = []
        for i, name in enumerate(("代理与 TUN", "Claude 保护", "IPv6 选路", "账号与站点")):
            r = row(gap=15)
            title = lab(name, "strong")
            title.setFixedWidth(119)
            state = lab()
            text = lab("", "muted", True)
            r.addWidget(title)
            r.addWidget(text, 1)
            r.addWidget(state)
            content.addLayout(r)
            self.rows.append((state, text))
        self.audit_line=lab("","tiny",True)
        content.addWidget(self.audit_line)
        b.addWidget(f)
        self.extra_frame, self.extra = card((17, 11, 15, 11), 4)
        r = row()
        self.alert = lab("", "muted", True)
        r.addWidget(self.alert, 1)
        self.more = btn("查看记录", self.detail, "link", "right")
        r.addWidget(self.more)
        self.extra.addLayout(r)
        b.addWidget(self.extra_frame)
        b.addStretch()

    def refresh(self):
        if self.ui.model.get("pin"):
            if self.ui.model.get("enhanced",{}).get("shield",{}).get("enabled"):
                self.ui.engine.post("shield_warm")
            self.ui.engine.post("refresh")
        else:
            self.ui.engine.post("offer")

    def detail(self):
        if self.ui.model.get("issues") or self.ui.model.get("due"):
            if self.ui.model.get("due") or any(i["origin"]=="MANUAL" for i in self.ui.model["issues"]):
                self.ui.switch(1)
            else:
                self.ui.switch(2)
        else:
            inspect_source(self.ui, 2)

    def render(self, m):
        d = m["colors"]
        x = m["x"]
        l = m["local"]
        c = d["tray"]
        self.mark.setPixmap(
            status_pix(c, 114).scaled(
                55, 55, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
        )
        self.head.setText(m["text"][0])
        if not m.get("enhanced") and m.get("recovery") and c in ("YELLOW","RED") and d["guard"] != "RED":
            self.head.setText("恢复核验已通过 1 / 2 轮")
        self.fix.setText("查看说明" if c == "GREEN" else "怎么处理")
        self.middle.setText(m["text"][1])
        self.bottom.setText(m["text"][2])
        self.head.setStyleSheet(f"color:{P[c][0]};")
        self.summary.setStyleSheet(
            f"QFrame#card{{background:{P[c][1]};border-radius:16px;border:1px solid {P[c][1]};}}"
        )
        seconds = (
            max(0, int(10 - (time.monotonic() - m["last_button"]) + 0.99)) if m["last_button"] else 0
        )
        self.action.setText(
            "设置线路"
            if not m["pin"]
            else "核验中…"
            if m["measuring"]
            else (f"{seconds} 秒" if seconds else "立即核验")
        )
        self.action.setEnabled(not m["measuring"] and not seconds)
        for tile in self.sources:
            tile.render(m)
        if not m["pin"]:
            proxy = ("未确认", "等待首次绑定", "GRAY")
        elif x["proxy"] == "CHANGED" or x["pin"] == "MISMATCH":
            proxy = ("需核对", sf.RULES.get(m["reason"], "线路有变化"), "RED")
        elif x["proxy"] != "OK":
            proxy = ("待核实", sf.RULES.get(m["reason"], "正在检查本机配置"), "GRAY")
        else:
            proxy = ("匹配", "  ·  ".join(filter(None,(f"127.0.0.1:{l['port']}",l.get('tun_alias'),m.get("enhanced",{}).get("owner") or "本机代理"))),"GREEN")
        guard = {"NA":"未接入","GREEN": "报告正常", "RED": "暂停", "GRAY": "待确认"}[d["guard"]]
        description = (
            "出口探测 " + sf.short_time(m["last_probe"]) if m["last_probe"] else "等待新的守护探测"
        )
        description += "   ·   " + (
            "已核对进程身份" if m["identity"] == "verified" else "进程身份未独立核实"
        )
        n = sum(v["at"] >= time.time() * 1000 - 86400000 for v in m["history"]["interruptions"])
        if n:
            description += f"   ·   近 24 小时暂停 {n}{'+' if n >= 250 else ''} 次"
        if d["guard"]=="NA":description="通用模式，不需要安装 Claude 或守护"
        e=m.get("enhanced",{})
        protection=e.get("shield",{})
        if protection.get("enabled"):
            guard=protection["title"]
            description=ui4.coverage(protection)
            if protection.get("hint"):
                description+=" · 查看本机详情"
        self.audit_line.setText(ui4.summary(e))
        self.audit_line.setVisible(bool(e))
        v6 = {
            "CANDIDATE": ("潜在旁路", "存在非 TUN 候选路径，尚未证实泄漏", "YELLOW"),
            "UNKNOWN": ("待确认", "本机路由审计不完整", "GRAY"),
            "NOT_SEEN": ("未发现", "本次未发现非 TUN 公网候选路径", "GREEN"),
        }[x["v6"]]
        sites = [r["label"] for r in m["issues"] if r["origin"] == "MANUAL"]
        if sites:
            accounts = ("看记录", "、".join(sites[:3]) + " 有人工异常，其他站点单独判断", d["site"])
        else:
            accounts = ("未验证", "ChatGPT、Claude、Gemini 等均未尝试登录", "GRAY")
        for (state, text), (tag, note, color) in zip(
            self.rows, [proxy, (guard, description, d["guard"]), v6, accounts]
        ):
            badge(state, tag, "GRAY" if color=="NA" else color)
            text.setText(note)
        count = len(m["issues"])
        due = len(m["due"])
        extra = len(m["series"]) == 3
        self.extra_frame.setVisible(bool(count or due or extra))
        notes = []
        if count:
            notes.append(f"{count} 条未结事件")
        if x["clock"] == "YELLOW":
            notes.append("按网页响应时间估算，请核对 Windows 日期和时间")
        if m["recovery"]:
            notes.append("已取得 1 / 2 轮恢复证据")
        if due:
            notes.append(f"{due} 项人工复核到期")
        if extra:
            notes.append("代理 IPv6  " + m["series"][2]["value"])
        self.alert.setText("    ·    ".join(notes))
        self.more.setText("查看记录" if count or due else "IPv6 详情")


def table(columns):
    t = QTableWidget(0, len(columns))
    t.setHorizontalHeaderLabels([k for k, _ in columns])
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setShowGrid(False)
    t.verticalHeader().hide()
    t.verticalHeader().setDefaultSectionSize(39)
    t.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    t.horizontalHeader().setMinimumSectionSize(54)
    t.setMinimumHeight(155)
    t.setWordWrap(False)
    for i, (k, w) in enumerate(columns):
        if w:
            t.horizontalHeader().setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
            t.setColumnWidth(i, w)
        else:
            t.horizontalHeader().setSectionResizeMode(i, QHeaderView.ResizeMode.Stretch)
    return t


def fill(t, records):
    current = t.currentRow()
    scroll_top = t.verticalScrollBar().value()
    t.setUpdatesEnabled(False)
    t.setRowCount(len(records))
    for i, values in enumerate(records):
        for j, value in enumerate(values):
            text, color = value if isinstance(value, tuple) else (value, None)
            cell = QTableWidgetItem(str(text))
            cell.setToolTip(str(text))
            if color:
                cell.setForeground(QColor(P[color][0]))
            t.setItem(i, j, cell)
    if records:
        t.selectRow(max(0, min(current, len(records) - 1)))
    t.verticalScrollBar().setValue(scroll_top)
    t.setUpdatesEnabled(True)


class ReviewPage(QWidget):
    def __init__(self, ui):
        super().__init__()
        self.ui = ui
        b = box(self, pad=(24, 18, 24, 14), gap=13)
        bar = row()
        bar.addWidget(lab("人工复核", "title"))
        bar.addStretch()
        bar.addWidget(btn("深度复核",lambda:ui4.deep(ui),"link"))
        bar.addWidget(btn("怎么填",ui.manual_help,"link"))
        self.addsite = btn("添加站点", lambda: dialogs.custom_site(ui), "flat", "plus")
        self.add = btn("记录结果", self.review, "main", "review")
        bar.addWidget(self.addsite)
        bar.addWidget(self.add)
        b.addLayout(bar)
        self.hint = lab("双击下方站点记录结果。不确定当时走哪条线路时，保留「出口未核实」。", "muted", True)
        b.addWidget(self.hint)
        self.warning, self.w = card((16, 11, 16, 10), 8)
        self.issues = QComboBox()
        self.issues.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.issues.setMinimumContentsLength(15)
        self.issues.currentIndexChanged.connect(self.select_issue)
        r = row()
        self.count = lab("未结事件", "strong")
        r.addWidget(self.count)
        r.addWidget(self.issues, 1)
        self.ack = btn("标记已读", self.ack_issue)
        self.resolve = btn("结案", self.finish, "main")
        r.addWidget(self.ack)
        r.addWidget(self.resolve)
        self.desc = lab("", "muted", True)
        self.w.addLayout(r)
        self.w.addWidget(self.desc)
        b.addWidget(self.warning)
        f, tbox = card((14, 12, 14, 10), 7)
        self.sites = table(
            [("站点", 150), ("最近人工记录", 0), ("线路关联", 140), ("复核安排", 114), ("记录时间", 133)]
        )
        self.sites.cellDoubleClicked.connect(lambda *_: self.review())
        self.sites.itemSelectionChanged.connect(self.site_selected)
        tbox.addWidget(self.sites)
        bar = row()
        self.siteinfo = lab("", "muted", True)
        bar.addWidget(self.siteinfo, 1)
        self.edit = btn("编辑站点", self.edit_site, "link")
        bar.addWidget(self.edit)
        tbox.addLayout(bar)
        b.addWidget(f, 1)
        self.ids = []
        self.rows = []
        self.signature = None

    def selected(self):
        i = self.sites.currentRow()
        return self.ids[i] if 0 <= i < len(self.ids) else None

    def review(self):
        if self.ui.model["pin"]:
            dialogs.Review(self.ui, self.selected()).exec()

    def edit_site(self):
        original = next(
            (s for s in self.ui.model["cfg"]["manual_sites"] if s["id"] == self.selected()), None
        )
        if original:
            dialogs.custom_site(self.ui, original)

    def site_selected(self):
        self.edit.setVisible(bool(self.selected() and self.selected() not in incidents.STANDARD))
        tip = {
            "MUSE": "若只在 Muse 看到俄罗斯，请记录该站点显示的 RU。",
            "CHATGPT": "ChatGPT 会话显示的位置不能代替 Codex CLI 出口。",
            "CLAUDE_WEB": "浏览器不自动继承 Claude 应用守护的覆盖范围。",
            "CLAUDE_CODE": "可在概览页核对本机设置，实际登录结果仍需自行判断。",
            "SPUR": "匿名代理标签与国家记录分开判断。",
            "GOOGLE": "核对页面显示的位置来源，避免把语言偏好当成 IP 地区。",
        }
        self.siteinfo.setText(tip.get(self.selected(), "双击站点可添加一条人工观察。不会自动访问网站。"))

    def select_issue(self):
        i = self.issues.currentIndex()
        if i < 0 or i >= len(self.rows):
            return
        r = self.rows[i]
        self.ack.setEnabled(not r["ack_ms"])
        self.ack.setText("已读" if r["ack_ms"] else "标记已读")
        self.resolve.setEnabled(r["origin"] == "MANUAL")
        strategy = (
            "须有新的人工证据才能结案"
            if r["origin"] == "MANUAL"
            else "等待守护新鲜报告"
            if r["subject"] == "CLAUDE_GUARD"
            else "需人工恢复来源并核验"
            if r["reason"] == "TLS_INVALID"
            else "需要连续两轮合格证据"
        )
        self.desc.setText(
            sf.short_time(r["opened_ms"], True)
            + " 起   ·   "
            + incidents.BINDING[r["binding"]]
            + "   ·   "
            + strategy
        )

    def ack_issue(self):
        if self.issues.currentIndex() >= 0:
            self.ui.engine.post("ack", iid=self.issues.currentData())

    def finish(self):
        i = self.issues.currentIndex()
        if 0 <= i < len(self.rows):
            dialogs.resolve(self.ui, self.rows[i])

    def render(self, m):
        signature = (m["issues"], m["due"], m["cfg"], m["history"]["reviews"], m["rev"])
        if signature == self.signature:
            return
        self.signature = signature
        self.add.setEnabled(m["pin"])
        self.addsite.setEnabled(m["pin"])
        self.addsite.setVisible(len(m["cfg"]["manual_sites"]) < 50)
        self.warning.setVisible(bool(m["issues"]))
        current = self.issues.currentData()
        self.issues.clear()
        self.rows = m["issues"]
        self.count.setText("未结事件  " + str(len(self.rows)))
        for r in self.rows:
            self.issues.addItem(
                f"{sf.SIGNAL[r['severity']]}   ·   {r['label']}   ·   {incidents.REASONS.get(r['reason'], r['reason'])}",
                r["id"],
            )
        if current:
            dialogs.pick(self.issues, current)
        self.select_issue()
        cfg = m["cfg"]
        all_sites = incidents.names(cfg)
        latest = {}
        for r in m["history"]["reviews"]:
            sid = r["custom_site"] or r["subject"]
            if sid not in latest:
                latest[sid] = r
        self.ids = sorted(all_sites, key=lambda s: s not in m["due"])
        rs = []
        for sid in self.ids:
            last = latest.get(sid)
            days = cfg["reviews"].get(sid.lower() + "_days", cfg["reviews"]["session_days"])
            days = next((s["days"] for s in cfg["manual_sites"] if s["id"] == sid), days)
            due = ("已到期", "YELLOW") if sid in m["due"] else f"{days} 天" if days else "按需"
            text = "未验证"
            binding, date = "—", "—"
            if last:
                text = incidents.RESULTS[last["result"]] + (
                    " · " + last["country"] if last["country"] else ""
                )
                binding = incidents.BINDING[last["binding"]]
                if last["binding"] == "SAME" and last["alias"] != m["alias"]:
                    binding = "此前固定出口"
                date = sf.short_time(last["at"], True)
            rs.append((all_sites[sid], text, binding, due, date))
        fill(self.sites, rs)
        self.site_selected()


EVENTS = {
    "OPEN": "创建事件",
    "ACK": "标记已读",
    "UPGRADE": "升级告警",
    "RECOVERY_SAMPLE": "恢复核验 1 / 2",
    "CLOSE": "结案",
    "BASELINE_ACCEPTED": "确认基线",
    "CONFIG_CHANGED": "更新设置",
    "NETWORK_EPOCH": "重新确认网络",
    "CIRCUIT_OPEN": "来源暂停",
    "CIRCUIT_RESUME": "来源恢复",
    "EXPORT_MASKED": "导出脱敏报告",
    "EXPORT_IP": "导出单一 IP",
    "CLOCK_JUMP": "时间突变",
    "STORAGE_RECOVERED": "存储恢复",
}
ACTIONS = {
    "RECOVERED": "已恢复",
    "OTHER_ROUTE": "另一线路",
    "FALSE_POSITIVE": "误报",
    "SUPERSEDED": "绑定已变更",
    "APPROVED": "确认出口及代理",
    "RECHECK": "原实时证据失效",
    "ACK": "保留原异常",
    "USER_CONFIG": "用户确认",
    "FIRST_GOOD": "等待下一次合格证据",
    "OBSERVATIONS": "本地保存",
}


class History(QWidget):
    def __init__(self, ui):
        super().__init__()
        self.ui = ui
        b = box(self, pad=(24, 18, 24, 16), gap=14)
        r = row()
        r.addWidget(lab("变化记录", "title"))
        r.addStretch()
        self.filter = dialogs.combo(
            {
                "observations": "出口与地区",
                "reviews": "人工复核",
                "events": "事件与处置",
                "interruptions": "守护暂停",
                "decisions": "判定快照",
            }
        )
        self.filter.setMinimumWidth(143)
        r.addWidget(self.filter)
        self.address = QComboBox()
        self.address.setMinimumWidth(137)
        r.addWidget(self.address)
        self.export = btn("导出记录", lambda: dialogs.export_dialog(ui), "", "download")
        r.addWidget(self.export)
        b.addLayout(r)
        pane, bb = card(13, 10)
        self.tip = lab("", "muted", True)
        bb.addWidget(self.tip)
        self.table = table([("时间", 140), ("来源", 129), ("出口", 132), ("记录", 0), ("补充信息", 162)])
        bb.addWidget(self.table, 1)
        self.empty = lab("尚无记录。完成核验后，这里会显示对应的时间和结果。", "muted", True)
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        bb.addWidget(self.empty, 1)
        b.addWidget(pane, 1)
        b.addWidget(
            lab("仅保存在本机   ·   最近 90 天   ·   表中显示本地时间，悬停可查看完整文本", "tiny", True)
        )
        self.filter.currentIndexChanged.connect(self.display)
        self.address.currentIndexChanged.connect(self.display)
        self.last = None

    def render(self, m):
        if self.last is m["history"]:
            return
        self.last = m["history"]
        self.export.setEnabled(m["pin"])
        selected = self.address.currentData()
        self.address.blockSignals(True)
        self.address.clear()
        self.address.addItem("全部出口", None)
        if m["alias"]:
            self.address.addItem(m["address"], m["alias"])
        for r in m["history"]["observations"]:
            if r["alias"] and self.address.findData(r["alias"]) == -1:
                self.address.addItem(r["alias"], r["alias"])
        dialogs.pick(self.address, selected)
        self.address.blockSignals(False)
        self.display()

    def display(self):
        m = self.ui.model
        if "history" not in m:
            return
        page = self.filter.currentData()
        history = m["history"][page]
        show = page in ("observations", "reviews")
        self.address.setVisible(show)
        alias = self.address.currentData() if show else None
        headings = {
            "observations": ["时间", "数据源", "出口", "核验结果", "其他指标"],
            "reviews": ["时间", "站点", "出口", "人工观察", "关联"],
            "events": ["时间", "对象", "操作", "原因", "处置"],
            "interruptions": ["首次观察", "记录间隔", "状态", "结束时间", "当时绑定"],
            "decisions": ["时间", "综合状态", "线路", "Claude 守护", "原因代码"],
        }
        self.table.setHorizontalHeaderLabels(headings[page])
        tips = {
            "observations": "仅比较同一固定出口和同一来源。换线后，新地区只归属新地址。显示最近 300 条。",
            "reviews": "记录仅代表手工核实的范围。显示最近 250 条。",
            "events": "已读保留事件，结案保留历史。显示最近 250 条。",
            "interruptions": "仅列守护报告的明确暂停或进程身份异常。记录间隔从首次发现算到恢复或归档，无法据此判定 IP 换了国家。",
            "decisions": "按观测当时的规则保存，历史颜色不作为当前证据。显示最近 150 条。",
        }
        self.tip.setText(tips[page])
        rows = []
        for r in history:
            stamp = sf.short_time(r["at"], True)
            if alias and alias not in (r.get("alias"), r.get("chosen")):
                continue
            if page == "observations":
                addr = r["alias"] or "未取得"
                result = sf.CODES.get(r["outcome"], r["outcome"])
                if r["outcome"] == "OK" and r["country"]:
                    before = r["previous"]
                    result = (
                        (
                            "首次观测 "
                            if not before
                            else (before + " → ")
                            if before != r["country"]
                            else ""
                        )
                        + r["country"]
                        + "  "
                        + sf.place(r["country"])
                    )
                    result = (result, "GREEN" if r["country"] == r.get("target","US") else "YELLOW")
                elif r["outcome"] == "CHANGED":
                    result = ("换线 · " + (r["country"] or "地区未知"), "RED")
                extra = (
                    f"AS{r['asn']}"
                    if r["asn"]
                    else r["colo"] or (f"HTTP {r['http_status']}" if r["http_status"] else "—")
                )
                rows.append((stamp, sf.NAMES[r["source"]], addr, result, extra))
            elif page == "reviews":
                detail = incidents.RESULTS[r["result"]] + (" · " + r["country"] if r["country"] else "")
                rows.append(
                    (
                        stamp,
                        incidents.label(r, m["cfg"]),
                        r["alias"] or "—",
                        detail,
                        incidents.BINDING[r["binding"]],
                    )
                )
            elif page == "interruptions":
                end = r["closed_ms"]
                delta = (end - r["at"]) / 1000 if end else None
                duration = (
                    sf.brief(delta)
                    if delta is not None and delta >= 60
                    else f"{delta:.1f} 秒"
                    if delta is not None
                    else "待核实"
                )
                outcome = "已恢复" if r["resolution"] == "RECOVERED" else "已归档" if end else "尚未恢复"
                rows.append(
                    (
                        stamp,
                        duration,
                        (outcome, "GREEN" if end else "YELLOW"),
                        sf.short_time(end, True) if end else "—",
                        r["alias"] or "未绑定",
                    )
                )
            elif page == "events":
                code = r["code"]
                what = incidents.label(r, m["cfg"]) if r["subject"] else "本机"
                detail = incidents.REASONS.get(r["reason"], ACTIONS.get(code, code))
                rows.append((stamp, what, EVENTS.get(r["kind"], "其他"), detail, ACTIONS.get(code, "—")))
            else:
                rows.append(
                    (
                        stamp,
                        (sf.SIGNAL[r["tray"]], r["tray"]),
                        (sf.SIGNAL[r["route"]], r["route"]),
                        (sf.SIGNAL[r["guard"]], "GRAY" if r["guard"]=="NA" else r["guard"]),
                        r["reason_codes"],
                    )
                )
        self.table.setVisible(bool(rows))
        self.empty.setVisible(not rows)
        fill(self.table, rows)


class Preferences(QWidget):
    def __init__(self, ui):
        super().__init__()
        self.ui = ui
        self.prev = None
        outer = box(self, pad=(24, 18, 24, 14), gap=12)
        bar = row()
        bar.addWidget(lab("设置", "title"))
        bar.addStretch()
        self.revert = btn("还原未保存的更改", self.reset, "flat")
        self.save = btn("保存设置", self.submit, "main", "check")
        bar.addWidget(self.revert)
        bar.addWidget(self.save)
        outer.addLayout(bar)
        inner = QWidget()
        b = box(inner, pad=(0, 0, 7, 0), gap=13)
        pane, self.base = card(17, 9)
        r = row()
        r.addWidget(lab("已确认的固定出口", "lead"))
        r.addStretch()
        self.see = btn("查看完整 IP", lambda: ui.engine.post("show_pin"), "link", "eye")
        r.addWidget(self.see)
        self.bind = btn("重新确认", lambda: ui.engine.post("offer"))
        r.addWidget(self.bind)
        self.base.addLayout(r)
        self.details = lab("", "muted", True)
        self.base.addWidget(self.details)
        self.appwarning = lab("", "muted", True)
        self.base.addWidget(self.appwarning)
        b.addWidget(pane)
        f, options = card(17, 8)
        strip=row()
        strip.addWidget(lab("Claude 保护与增强检查","lead"))
        strip.addStretch()
        self.features=btn("管理可选功能",lambda:ui4.settings(ui))
        strip.addWidget(self.features)
        options.addLayout(strip)
        self.summary=lab("","muted",True)
        options.addWidget(self.summary)
        b.addWidget(f)
        f, start = card(17, 9)
        start.addWidget(lab("启动与显示", "lead"))
        self.startup = {}
        g = QGridLayout()
        g.setSpacing(10)
        for i, (key, name) in enumerate(
            [
                ("user_sign_in", "登录 Windows 后启动"),
                ("minimize_to_tray", "登录启动时收起至托盘"),
                ("close_to_tray", "关闭主窗口时保留托盘"),
                ("mini_window", "启动时显示置顶桌面信号灯"),
            ]
        ):
            self.startup[key] = QCheckBox(name)
            g.addWidget(self.startup[key], i // 2, i % 2)
        start.addLayout(g)
        start.addWidget(
            lab(
                "从托盘右键菜单选择“退出监测”才会停止后台核验。开关仅管理当前用户的启动快捷方式。",
                "muted",
                True,
            )
        )
        b.addWidget(f)
        src, settings = card(17, 10)
        settings.addWidget(lab("来源与频率", "lead"))
        form = dialogs.line_form(settings)
        self.plan = dialogs.combo(
            {"public": "Cloudflare  +  IPinfo 匿名版", "lite": "Cloudflare  +  IPinfo Lite（专用凭据）"}
        )
        self.token = QLineEdit()
        self.token.setEchoMode(QLineEdit.EchoMode.Password)
        self.token.setMaxLength(256)
        self.token.setPlaceholderText("仅用于 Lite，原凭据不回显")
        form.addRow("核验来源", self.plan)
        self.tokenlabel = lab("Lite 凭据")
        form.addRow(self.tokenlabel, self.token)
        self.plan.currentIndexChanged.connect(self.toggle_plan)
        self.interval = QSpinBox()
        self.interval.setRange(30, 60)
        self.interval.setSuffix(" 分钟")
        self.ttl = QSpinBox()
        self.ttl.setRange(40, 90)
        self.ttl.setSuffix(" 分钟")

        def update_ttl():
            self.ttl.setMinimum(max(40, self.interval.value() + 5))

        self.interval.valueChanged.connect(update_ttl)
        form.addRow("自动核验间隔", self.interval)
        form.addRow("证据有效期", self.ttl)
        self.ipv6 = QCheckBox("额外经已确认代理核验 IPv6（每 6 小时最多一次）")
        settings.addWidget(self.ipv6)
        settings.addWidget(
            lab(
                "匿名版只向 Cloudflare 和 IPinfo 发起请求。可选 IPv6 会额外访问 api6.ipify.org，不会主动测试本机直连。",
                "muted",
                True,
            )
        )
        self.v6detail = btn("查看代理 IPv6 详情", lambda: inspect_source(ui, 2), "link", "right")
        settings.addWidget(self.v6detail, 0, Qt.AlignmentFlag.AlignLeft)
        b.addWidget(src)
        reviews, v = card(17, 10)
        v.addWidget(lab("人工复核提醒", "lead"))
        f = dialogs.line_form(v)
        self.remind = {}
        for key, title in (
            ("google_days", "Google 地区"),
            ("spur_days", "Spur 信誉"),
            ("muse_days", "Muse 地区"),
            ("session_days", "其他内置站点"),
        ):
            cb = dialogs.combo({0: "按需，不定时提醒", 7: "每 7 天", 14: "每 14 天",30:"每 30 天"})
            self.remind[key] = cb
            f.addRow(title, cb)
        b.addWidget(reviews)
        data, v = card(17, 10)
        v.addWidget(lab("本地数据", "lead"))
        v.addWidget(
            lab(
                "历史默认保留 90 天。未结事件、当前绑定与仍生效的限流记录单独保留。完整地址和 Lite 凭据由当前 Windows 用户的 DPAPI 保护。程序不读浏览器会话，不发送遥测。",
                "muted",
                True,
            )
        )
        from localdata import VERSION

        v.addWidget(lab(f"IP 健康监测   ·   v{VERSION}   ·   Windows x64", "tiny"))
        b.addWidget(data)
        b.addStretch()
        outer.addWidget(scroll(inner), 1)

    def toggle_plan(self):
        enabled = self.plan.currentData() == "lite"
        self.token.setVisible(enabled)
        self.tokenlabel.setVisible(enabled)
        if not enabled:
            self.token.clear()

    def render(self, m):
        self.save.setEnabled(m["pin"])
        self.see.setEnabled(m["pin"])
        self.v6detail.setVisible(len(m["series"]) == 3)
        self.bind.setText("长期换线" if m["pin"] else "设置线路")
        self.features.setEnabled(bool(m["pin"]))
        self.summary.setText(ui4.features(m))
        self.appwarning.setVisible(
            bool(
                m["startup_problem"]
                or m["reason"] in ("PROXY_CHANGE", "PORT_TUN", "APPROVAL", "SETTINGS")
            )
        )
        if m["startup_problem"]:
            self.appwarning.setText("当前启动快捷方式与保存设置不一致。保存设置时将再次核对。")
        else:
            self.appwarning.setText(
                "本机配置出现变化。核对系统代理、TUN 和守护批准列表后，才能继续核验。"
            )
        if self.prev == m["cfg"] and self.rev == m["rev"]:
            return
        self.prev = copy.deepcopy(m["cfg"])
        self.rev = m["rev"]
        n = m["cfg"]["network"]
        detail = f"{m['address']}   ·   {ui4.location(n['country'])}   ·   {n['proxy_url']}   ·   {n['tun_alias']}"
        if n["expected_asn"]:
            detail += f"   ·   AS{n['expected_asn']}"
        self.details.setText(
            (detail + f"\n版本 {m['rev']}    ·    确认于 " + sf.short_time(m["accepted"], True))
            if m["pin"]
            else "首次绑定后，才会允许自动核验。"
        )
        self.reset()

    def reset(self):
        c = self.ui.model["cfg"]
        for key, w in self.startup.items():
            w.setChecked(c["startup"][key])
        self.interval.setValue(c["sources"]["geo_interval_min"])
        self.ttl.setMinimum(max(40, self.interval.value() + 5))
        self.ttl.setValue(c["sources"]["geo_ttl_min"])
        dialogs.pick(self.plan, c["sources"]["ipinfo_plan"])
        self.token.clear()
        self.toggle_plan()
        self.ipv6.setChecked(c["ipv6"]["proxy_observation"])
        for key, w in self.remind.items():
            dialogs.pick(w, c["reviews"][key])

    def submit(self):
        c = copy.deepcopy(self.ui.model["cfg"])
        orig = copy.deepcopy(c)
        for key, w in self.startup.items():
            c["startup"][key] = w.isChecked()
        plan = self.plan.currentData()
        token = self.token.text().strip()
        c["sources"].update(
            geo_interval_min=self.interval.value(),
            geo_ttl_min=self.ttl.value(),
            ipinfo_plan=plan,
            ipinfo_url="https://api.ipinfo.io/lite/me" if plan == "lite" else "https://ipinfo.io/json",
            credential_ref="dpapi:ipinfo-lite" if plan == "lite" else None,
        )
        c["ipv6"]["proxy_observation"] = self.ipv6.isChecked()
        for key, w in self.remind.items():
            c["reviews"][key] = w.currentData()
        message = []
        if c["sources"] != orig["sources"] or c["ipv6"] != orig["ipv6"] or token:
            message.append("来源或频率变化后将重新取得当前网络的核验证据。")
            message.append("地区来源为 " + self.plan.currentText() + "。")
            if c["ipv6"]["proxy_observation"]:
                message.append("允许额外经代理访问 api6.ipify.org。")
        if c["startup"] != orig["startup"] or self.ui.model["startup_problem"]:
            message.append(
                "登录启动"
                + ("开启" if c["startup"]["user_sign_in"] else "关闭")
                + "，仅管理本程序的启动快捷方式。"
            )
        if c["reviews"] != orig["reviews"]:
            message.append("更新本机复核安排，不自动访问这些站点。")
        if not message:
            self.ui.toast("当前设置没有变化。")
            return
        if dialogs.confirm(self.ui, "应用这些设置", "\n".join(message), "确认保存"):
            self.ui.engine.post("prefs", cfg=c, token=token or None)
            self.token.clear()
