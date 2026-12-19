"""Local, explicit confirmation and review dialogs. No clipboard or external links."""

from __future__ import annotations

import copy
import re
import secrets

import contract
import incidents
import surface
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QLineEdit,
    QPlainTextEdit,
)
from style import box, btn, card, divider, lab, row, scroll


def combo(items, selected=None):
    c = QComboBox()
    for key, name in items.items():
        c.addItem(name, key)
    if selected is not None:
        c.setCurrentIndex(max(0, c.findData(selected)))
    return c


def pick(widget, val):
    widget.setCurrentIndex(max(0, widget.findData(val)))


def line_form(layout):
    f = QFormLayout()
    f.setVerticalSpacing(12)
    f.setHorizontalSpacing(18)
    f.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    f.setFormAlignment(Qt.AlignmentFlag.AlignTop)
    f.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    layout.addLayout(f)
    return f


class Panel(QDialog):
    def __init__(self, parent, title, subtitle="", w=470):
        super().__init__(parent)
        self.setWindowTitle(title + "  ·  IP 健康监测")
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setFixedWidth(w)
        self.outer = box(self, pad=22, gap=15)
        self.outer.addWidget(lab(title, "title", True))
        if subtitle:
            self.outer.addWidget(lab(subtitle, "muted", True))
        self.paper, self.body = card(18, 11)
        self.outer.addWidget(self.paper)
        self.hint = lab("", "muted", True)
        self.hint.hide()
        self.outer.addWidget(self.hint)

    def actions(self, caption, fn=None, back="取消"):
        bar = row()
        bar.addStretch()
        if back:
            bar.addWidget(btn(back, self.reject))
        self.ok = btn(caption, fn or self.accept, "main")
        bar.addWidget(self.ok)
        self.outer.addLayout(bar)

    def exec(self):
        try:
            return super().exec()
        finally:
            # Release modal widgets, including transient revealed IP and report
            # preview fields, once the caller has read the synchronous result.
            self.deleteLater()

    def warn(self, text):
        self.hint.setText(text)
        self.hint.show()

    def fit(self):
        screen = self.screen().availableGeometry()
        self.ensurePolished()
        self.outer.activate()
        h = self.outer.totalHeightForWidth(self.width())
        if h < 0:
            h = self.outer.sizeHint().height()
        if h > screen.height() - 64:
            self.outer.removeWidget(self.paper)
            s = scroll(self.paper)
            self.outer.insertWidget(2, s, 1)
        self.resize(self.width(), min(screen.height() - 64, h + 2))

    def showEvent(self, event):
        super().showEvent(event)
        if not getattr(self, "fitted", False):
            self.fitted = True
            self.fit()


def confirm(parent, title, message, accept="确认"):
    d = Panel(parent, title, w=444)
    d.body.addWidget(lab(message, "", True))
    d.actions(accept)
    d.fit()
    return bool(d.exec())


def reveal_ip(parent, ip):
    d = Panel(parent, "本机查看固定 IP", "完整地址只在此窗口显示，15 秒后自动关闭。", 440)
    v = lab(ip, "mono", True)
    d.body.addWidget(v)
    d.actions("关闭", back=None)
    QTimer.singleShot(15000, d, d.reject)
    d.exec()


class Review(Panel):
    def __init__(self, parent, sid=None):
        super().__init__(
            parent, "添加复核记录", "只记录你亲眼看到的结果。这里不会发起登录或网站请求。", 480
        )
        self.ui = parent
        self.rev = parent.model["rev"]
        form = line_form(self.body)
        self.target=parent.model["cfg"]["network"]["country"]
        self.site = combo(incidents.names(parent.model["cfg"]), sid or "MUSE")
        form.addRow("站点", self.site)
        self.result = QComboBox()
        form.addRow("观察结果", self.result)
        self.country = QLineEdit()
        self.country.setMaxLength(2)
        self.country.setPlaceholderText("选填，两位代码，如 RU")
        form.addRow("显示地区", self.country)
        self.binding = combo(incidents.BINDING, "UNKNOWN")
        form.addRow("实际线路", self.binding)
        self.explain = lab("", "muted", True)
        self.body.addWidget(self.explain)
        self.body.addWidget(divider())
        self.body.addWidget(
            lab(
                "仅在能核实该站点使用同一出口时选择“已核实固定出口”。验证码、普通 403、语言改变或访问超时可记为“无法确认”。",
                "muted",
                True,
            )
        )
        self.site.currentIndexChanged.connect(self.changed)
        self.result.currentIndexChanged.connect(self.kind)
        self.changed()
        self.actions("保存记录", self.save)
        self.fit()

    def changed(self):
        spur = self.site.currentData() == "SPUR"
        keys = (
            ("UNCERTAIN", "ANONYMOUS", "NOT_ANONYMOUS")
            if spur
            else ("UNCERTAIN", "EXPECTED", "UNEXPECTED", "DENIED")
        )
        self.result.clear()
        for k in keys:
            self.result.addItem(incidents.RESULTS[k], k)
        self.country.setEnabled(not spur)
        if spur:
            self.country.clear()
        self.explain.setText(
            {
                "MUSE": "可记录 Muse 单独显示的地区。例如显示俄罗斯，选择地区不符并填 RU。",
                "SPUR": "记录页面是否明确将本出口标为匿名代理。该标记不代表国家变化。",
                "GOOGLE": "先核对位置来源。搜索语言、设备定位和国家域名都可能受其他设置影响。",
                "CLAUDE_CODE": "守护报告与该应用实际登录记录分别展示。",
            }.get(
                self.site.currentData(), "仅在服务明确写出地区限制时选择地区拒绝。该记录只影响这个站点。"
            )
        )

    def kind(self):
        v = self.result.currentData()
        if v == "EXPECTED":
            self.country.setText(self.target)
        elif self.country.text() == self.target:
            self.country.clear()

    def save(self):
        value = self.country.text().strip().upper() or None
        if value and (value not in contract.COUNTRIES):
            self.warn("请填写有效的两位国家代码，或留空。")
            return
        r = self.result.currentData()
        if (r == "UNEXPECTED" and value == self.target) or (r == "EXPECTED" and value not in (self.target, None)):
            self.warn("观察结果与国家代码不一致，请核对。")
            return
        self.ui.engine.post(
            "review",
            sid=self.site.currentData(),
            result=r,
            country=value,
            binding=self.binding.currentData(),
            revision=self.rev,
        )
        self.accept()


def resolve(parent, r):
    d = Panel(parent, "为 " + r["label"] + " 的记录结案", "只影响本条人工记录，原始证据仍会保留。", 464)
    d.body.addWidget(
        lab(
            incidents.REASONS[r["reason"]] + "    ·    " + incidents.BINDING[r["binding"]],
            "strong",
            True,
        )
    )
    how = combo(
        {
            "RECOVERED": "同站、同范围已重新核实正常",
            "OTHER_ROUTE": "确认当时使用了另一条线路",
            "FALSE_POSITIVE": "确认提示与出口地区无关",
        }
    )
    d.body.addWidget(how)
    d.actions("按所选证据结案")
    if d.exec():
        parent.engine.post("resolve", iid=r["id"], resolution=how.currentData())


def custom_site(parent, original=None):
    d = Panel(
        parent, "编辑本地站点" if original else "添加本地站点", "只增加一项本机记录，不添加外部请求。"
    )
    entry = QLineEdit(original["label"] if original else "")
    entry.setPlaceholderText("最多 32 字的简称，请勿输入网址或账号")
    entry.setMaxLength(32)
    interval = combo(
        {0: "按需复核", 7: "每 7 天提醒", 14: "每 14 天提醒",30:"每 30 天提醒"}, original["days"] if original else 0
    )
    d.body.addWidget(entry)
    d.body.addWidget(interval)

    def save():
        name = entry.text().strip()
        cfg = copy.deepcopy(parent.model["cfg"])
        if not re.fullmatch(r"[A-Za-z0-9一-鿿][A-Za-z0-9一-鿿 _-]{0,31}", name):
            d.warn("请输入中文、英文字母或数字开头的站点简称。")
            return
        sid = original["id"] if original else "local_" + secrets.token_hex(8)
        if any(k != sid and v.casefold() == name.casefold() for k, v in incidents.names(cfg).items()):
            d.warn("这个名称已经使用。")
            return
        arr = [s for s in cfg["manual_sites"] if s["id"] != sid]
        if len(arr) >= 50:
            d.warn("最多保存 50 个自定义站点。")
            return
        arr.append(dict(id=sid, label=name, days=interval.currentData()))
        cfg["manual_sites"] = arr
        parent.engine.post("prefs", cfg=cfg)
        d.accept()

    if original:

        def remove():
            if not confirm(d, "移除此站点", "已有事件和历史仍保留，之后不会再提醒这个站点。", "移除"):
                return
            cfg = copy.deepcopy(parent.model["cfg"])
            cfg["manual_sites"] = [i for i in cfg["manual_sites"] if i["id"] != original["id"]]
            parent.engine.post("prefs", cfg=cfg)
            d.accept()

        d.body.addWidget(btn("移除此站点", remove, "link"))
    d.actions("保存", save)
    d.exec()


def export_dialog(parent):
    options = {None: "全部出口，默认脱敏"}
    options[parent.model["alias"]] = "固定出口 · " + parent.model["address"]
    for r in parent.model["history"]["observations"]:
        if r["alias"] and r["alias"] not in options:
            options[r["alias"]] = r["alias"] + " · 曾经观测到"
    d = Panel(
        parent,
        "导出本地核验记录",
        "只包含观测时间、报告内随机别名、网络来源、地区和核验结果。不会上传。",
        474,
    )
    choice = combo(options)
    d.body.addWidget(choice)
    full = QCheckBox("本次导出包含该出口的完整 IP")
    full.setEnabled(False)

    def changed():
        full.setChecked(False)
        full.setEnabled(choice.currentData() is not None)

    choice.currentIndexChanged.connect(changed)
    d.body.addWidget(full)
    d.body.addWidget(
        lab("完整 IP 只允许选择一个出口。请先预览并检查收件范围，此选项不会保留。", "muted", True)
    )
    d.actions("生成预览")
    if d.exec():
        parent.engine.post("export", alias_name=choice.currentData(), include=full.isChecked())


def preview(parent, a):
    d = Panel(
        parent,
        "检查 JSON 报告",
        "本次将包含完整 IP，请确认用途。"
        if a["include"]
        else "已遮掩完整地址。每份报告使用新的随机别名。",
        600,
    )
    raw = QPlainTextEdit()
    raw.setReadOnly(True)
    raw.setPlainText(a["payload"])
    raw.setMinimumHeight(275)
    raw.setStyleSheet("font-family:Consolas;font-size:13px;")
    d.body.addWidget(raw)
    d.actions("另存为")
    if d.exec():
        path, _ = QFileDialog.getSaveFileName(
            parent,
            "保存至本机新文件",
            "IP-health-"
            + surface.short_time(__import__("time").time() * 1000).replace(":", "")
            + ".json",
            "JSON (*.json)",
        )
        if path:
            parent.engine.post("save_report", nonce=a["nonce"], path=path)
            return
    parent.engine.post("clear_preview")
