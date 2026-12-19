"""Windows shell, tray, summary window, native power notifications and nonblocking UI."""

from __future__ import annotations

import ctypes
import hashlib
import queue
import time
from ctypes import wintypes

import dialogs
import localdata as ld
import pages
import style
import surface as sf
import win32api
import win32event
import win32security
import winerror
from PySide6.QtCore import QAbstractNativeEventFilter, Qt, QTimer
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QMenu,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QWidget,
)
from style import (
    P,
    box,
    btn,
    card,
    divider,
    icon_glyph,
    lab,
    row,
    scroll,
    status_icon,
    status_pix,
)


def singleton():
    """An auto-reset event scoped to this user and login session. IPC supports 'show' only."""
    sid = win32security.ConvertSidToStringSid(ld.user_sid())
    name = "Local\\IPHealthMonitor.Show." + hashlib.sha256(sid.encode()).hexdigest()[:24]
    h = win32event.CreateEvent(None, False, False, name)
    if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
        win32event.SetEvent(h)
        h.Close()
        return None
    return h


class DesktopEvents(QAbstractNativeEventFilter):
    def __init__(self, ui):
        super().__init__()
        self.ui = ui
        self.explorer = ctypes.windll.user32.RegisterWindowMessageW("TaskbarCreated")
        self.last = 0

    def nativeEventFilter(self, kind, ptr):
        if bytes(kind) in (b"windows_generic_MSG", b"windows_dispatcher_MSG"):
            msg = wintypes.MSG.from_address(int(ptr))
            if msg.message == 0x218 and msg.wParam in (4, 6, 7, 18):
                if time.monotonic() - self.last > 0.5:
                    self.last = time.monotonic()
                    self.ui.engine.post("resume")
                    QTimer.singleShot(0, self.ui.on_invalidate)
            elif self.explorer and msg.message == self.explorer:
                QTimer.singleShot(500, self.ui.restore_tray)
            elif msg.message == 0x1A:
                self.ui.engine.post("inspect")
        return False, 0


from lamp import Mini


def stale_model(current, force=False):
    """Retract positive verdicts from display even while the writer is busy."""
    if "colors" not in current:
        return current
    t = time.monotonic()
    stalled = force or t - current["timestamp"] > 3
    g = stalled or (current["colors"]["guard"] == "GREEN" and t >= current["guard_expires"])
    expired = stalled or any(r["expires"] and r["expires"] <= t for r in current["series"][:2])
    if expired and current.get("enhanced",{}).get("shield",{}).get("enabled"):
        g = True
    if not g and not expired:
        return current
    m = dict(current)
    m["stalled"] = bool(stalled or expired)
    d = m["colors"] = dict(current["colors"])
    if g and d["guard"] == "GREEN":
        d["guard"] = "GRAY"
        if m.get("enhanced",{}).get("shield",{}).get("enabled"):
            from claude_shield import view
            m["enhanced"] = dict(m["enhanced"],shield=view("CHECK",enabled=True,registered=True))
    if expired and d["route"] == "GREEN":
        d["route"] = "GRAY"
    if d["tray"] == "GREEN":
        d["tray"] = "GRAY"
    if d["tray"] == "GRAY":
        m["text"] = (
            "等待守护的新报告" if not expired else "正在重新确认当前网络",
            m["text"][1] if not expired else m["address"] + "   ·   已撤销过期证据",
            "当前证据不完整   ·   各站登录未验证",
        )
    if expired:
        m["series"] = [
            dict(
                s,
                kind="EXPIRED",
                color="GRAY",
                value="待核验",
                country=None,
                captured=None,
                change="",
                expires=0,
            )
            if stalled or (s["expires"] and s["expires"] <= t)
            else s
            for s in m["series"]
        ]
    m["can_check"] = False
    return m


class Window(QMainWindow):
    def __init__(self, engine, *, tray_start=False, session=None, testing=False):
        super().__init__()
        self.engine = engine
        self.session = session
        self.testing = testing
        self.tray_start = tray_start
        self.app = QApplication.instance()
        self.model = {}
        self.model_id = -1
        self.shutting = False
        self.ready = False
        self.binding = None
        self.tray_color = None
        self.last_error = None
        self.last_render = None
        self.last_tray_check = 0
        self.manual_mini = None
        self.forced = False
        self.msg_to = 0
        self.status_text = ""
        self.setWindowTitle(ld.TITLE)
        self.setWindowIcon(status_icon(brand=True))
        self.resize(876, 648)
        self.setMinimumSize(670, 430)
        screen = self.screen().availableGeometry()
        self.resize(min(self.width(), screen.width() - 30), min(self.height(), screen.height() - 64))
        self.move(screen.center() - self.rect().center())
        root = QWidget()
        root.setObjectName("root")
        layout = box(root, gap=0)
        self.setCentralWidget(root)
        top = QWidget()
        top.setObjectName("paper")
        bar = row(top, pad=(23, 13, 20, 13), gap=6)
        symbol = lab()
        symbol.setPixmap(status_pix(brand=True, size=32))
        bar.addWidget(symbol)
        bar.addSpacing(4)
        self.word = lab(ld.TITLE, "brand")
        bar.addWidget(self.word)
        bar.addStretch(1)
        self.nav = []
        for n, (name, icon) in enumerate(
            [
                ("概览", "dashboard"),
                ("人工复核", "review"),
                ("变化记录", "history"),
                ("设置", "settings"),
            ]
        ):
            b = btn(name, lambda i=n: self.switch(i), "nav", icon)
            b.setCheckable(True)
            b.setToolTip(f"Ctrl+{n + 1}   {name}")
            bar.addWidget(b)
            self.nav.append(b)
            QShortcut(QKeySequence("Ctrl+" + str(n + 1)), self, activated=lambda i=n: self.switch(i))
        self.nav[0].setChecked(True)
        bar.addStretch(1)
        self.pin = btn("", self.toggle_mini, "flat", "pin")
        self.pin.setToolTip("显示或暂时收起桌面信号灯  ·  Ctrl+M")
        self.pin.setAccessibleName("桌面信号灯")
        self.pin.setFixedWidth(37)
        self.help_button = btn("?", self.open_manual, "flat")
        self.help_button.setToolTip("功能与操作清单  ·  F1")
        self.help_button.setAccessibleName("功能与操作清单")
        self.help_button.setFixedWidth(32)
        bar.addWidget(self.help_button)
        bar.addWidget(self.pin)
        layout.addWidget(top)
        layout.addWidget(divider())
        self.stack = QStackedWidget()
        layout.addWidget(self.stack, 1)
        self.pages = [
            pages.Overview(self),
            pages.ReviewPage(self),
            pages.History(self),
            pages.Preferences(self),
        ]
        for i, page in enumerate(self.pages):
            self.stack.addWidget(scroll(page) if i == 0 else page)
        self.prompt = QWidget()
        pl = box(self.prompt, pad=(40, 20, 40, 20))
        pl.addStretch()
        panel, self.warning = card(25, 14)
        self.error_title = lab("正在读取本机状态", "title", True)
        self.error_text = lab("等待经过确认的固定出口与守护报告。", "muted", True)
        self.warning.addWidget(self.error_title)
        self.warning.addWidget(self.error_text)
        r = row()
        r.addStretch()
        self.repair = btn("恢复已确认设置", self.repair_config)
        self.retry = btn("重试", lambda: self.engine.post("retry"), "main")
        r.addWidget(self.repair)
        r.addWidget(self.retry)
        self.repair.hide()
        self.retry.hide()
        self.warning.addLayout(r)
        pl.addWidget(panel)
        pl.addStretch()
        self.stack.addWidget(self.prompt)
        self.stack.setCurrentIndex(4)
        layout.addWidget(divider())
        foot = row(pad=(24, 10, 22, 10), gap=12)
        self.status = lab("本机启动中…", "tiny", True)
        foot.addWidget(self.status, 1)
        self.caption = lab("本机监测   ·   v" + ld.VERSION, "tiny")
        foot.addWidget(self.caption)
        layout.addLayout(foot)
        self.tray = QSystemTrayIcon(self)
        self.menu = QMenu(self)
        self.menu_status = self.menu.addAction("正在读取本机状态")
        self.menu_status.setEnabled(False)
        self.menu.addSeparator()
        self.menu.addAction("打开 IP 健康监测", self.open_main)
        self.menu.addAction("立即核验", lambda: self.engine.post("refresh"))
        self.menu.addAction("人工复核", lambda: self.open_main(1))
        self.menu.addAction("变化记录", lambda: self.open_main(2))
        self.menu.addAction("设置", lambda: self.open_main(3))
        self.menu.addAction("为什么亮灯", self.show_advice)
        self.menu.addAction("功能与操作清单", self.open_manual)
        self.mini_action = self.menu.addAction("显示桌面信号灯", self.toggle_mini)
        self.tray.setContextMenu(self.menu)
        self.tray.setIcon(status_icon("GRAY"))
        self.tray.activated.connect(self.activate)
        self.tray.messageClicked.connect(self.show_advice)
        self.mini = Mini(self)
        self.menu.addAction("桌面灯回到右下角", self.reset_lamp)
        self.menu.addSeparator()
        self.menu.addAction("退出监测", self.shutdown)
        self.tray.setToolTip("IP 健康监测 · 等待本机状态")
        self.natives = DesktopEvents(self)
        self.app.installNativeEventFilter(self.natives)
        # Receive broadcast power events even when login starts with the main window hidden.
        if not testing:
            self.winId()
        self.timer = QTimer(self)
        self.timer.setInterval(240)
        self.timer.timeout.connect(self.pulse)
        self.expiry = QTimer(self)
        self.expiry.setTimerType(Qt.TimerType.PreciseTimer)
        self.expiry.setSingleShot(True)
        self.expiry.timeout.connect(self.pulse)
        if not testing:
            self.tray.show()
            self.timer.start()
            if not tray_start or not self.tray.isSystemTrayAvailable():
                self.show()
        self.app.styleHints().colorSchemeChanged.connect(self.retheme)
        QShortcut(QKeySequence("F1"), self, activated=self.open_manual)
        QShortcut(QKeySequence("F5"), self, activated=lambda: self.engine.post("refresh"))
        QShortcut(QKeySequence("Ctrl+M"), self, activated=self.toggle_mini)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "word"):
            self.word.setVisible(event.size().width() >= 825)

    def retheme(self, *_):
        style.setup(self.app)
        for b in self.findChildren(QPushButton):
            icon = b.property("glyph")
            if icon:
                b.setIcon(
                    icon_glyph(
                        icon,
                        P["onbrand"]
                        if b.property("role") == "main"
                        else P["brand"]
                        if b.property("role") == "link"
                        else P["muted"],
                    )
                )
        self.tray_color = None
        self.model_id = -1
        self.pages[1].signature = None
        self.pages[2].last = None
        self.pulse()

    def open_main(self, page=None):
        if self.shutting:
            return
        self.showNormal()
        if not self.testing:
            # STARTF_USESHOWWINDOW can consume the first native ShowWindow request
            # as SW_HIDE even after Qt marks the widget visible. A user explicitly
            # activated this window, so reconcile the real HWND before raising it.
            native = wintypes.HWND(int(self.winId()))
            if not ctypes.windll.user32.IsWindowVisible(native):
                ctypes.windll.user32.ShowWindow(native, 5)
        self.raise_()
        self.activateWindow()
        if type(page) is int:
            self.switch(page)
        elif self.ready:
            self.pages[self.stack.currentIndex()].render(self.model)

    def activate(self, reason):
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.open_main(0)

    def switch(self, i):
        if not self.ready or not 0 <= i < 4:
            return
        for k, b in enumerate(self.nav):
            b.setChecked(k == i)
        self.stack.setCurrentIndex(i)
        self.pages[i].render(self.model)

    def restore_tray(self):
        if self.testing or self.shutting:
            return
        self.tray.hide()
        self.tray.show()
        if not self.tray.isSystemTrayAvailable() and not self.isVisible():
            self.open_main()

    def open_manual(self):
        from PySide6.QtGui import QDesktopServices
        from PySide6.QtCore import QUrl

        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(ld.ASSET / "handbook.html"))):
            self.open_main()
            self.toast("请打开程序包中的《功能与操作清单》。")

    def show_advice(self):
        import explain

        explain.show(self)

    def manual_help(self):
        import explain

        explain.manual_help(self)

    def reset_lamp(self):
        if self.ready:
            self.mini.reset_position()
            if not self.mini.isVisible():
                self.toggle_mini()

    def toggle_mini(self):
        if not self.ready:
            return
        if self.mini.isVisible():
            self.mini.hide()
        else:
            self.mini.render(self.model)
            self.mini.display()
        self.mini_action.setText("暂时隐藏桌面灯" if self.mini.isVisible() else "显示桌面信号灯")

    def toast(self, text):
        self.msg_to = time.monotonic() + 5
        self.status.setText(text)

    def on_invalidate(self):
        self.forced = (
            self.engine.invalidate.is_set()
            or self.model.get("epoch") != getattr(self.engine, "epoch", b"").hex()[:12]
        )
        self.model_id = -1
        self.pulse()

    def repair_config(self):
        if dialogs.confirm(
            self,
            "恢复最近确认的设置",
            "从本机数据库取回通过完整性检查的设置，替换异常设置文件。保留事件和观测历史。",
            "恢复设置",
        ):
            self.engine.post("repair")

    def message(self, topic, a):
        if topic == "message":
            self.toast(a["text"])
        elif topic == "shield_result":
            self.toast(a["text"])
            if not self.testing:
                if a["ok"]:
                    self.tray.showMessage("Claude 网络保护",a["text"],QSystemTrayIcon.MessageIcon.Information,8000)
                else:
                    d=dialogs.Panel(self,"Claude 保护未能完成",w=470)
                    d.body.addWidget(lab(a["text"],"",True))
                    d.body.addWidget(lab("可在「设置 → 管理可选功能」重试。看到保护状态确认前，请先不要使用 Claude。","muted",True))
                    d.actions("知道了",back=None)
                    d.fit()
                    d.exec()
        elif topic == "notice" and not self.testing:
            self.tray.showMessage(a["title"], a["body"], QSystemTrayIcon.MessageIcon.Information, 8000)
        elif topic in {"wizard","tested","wizard_ip","wizard_saved","wizard_error"}:
            import ui4
            ui4.handle(self,topic,a)
        elif topic == "show_pin":
            dialogs.reveal_ip(self, a["ip"])
        elif topic == "preview":
            dialogs.preview(self, a)
        elif topic == "settings_saved":
            self.toast("已保存到本机。")

    def fault(self, m):
        self.ready = False
        if self.binding:
            self.binding.sent=False
            self.binding.reject()
        self.mini.render(m)
        if not self.testing and self.model.get("cfg",{}).get("startup",{}).get("mini_window"):
            self.mini.display()
        self.stack.setCurrentIndex(4)
        self.error_title.setText("本地数据暂不可用，已停止外部核验")
        self.error_text.setText(
            "未使用历史结果显示绿灯。请检查配置、用户权限或磁盘空间。程序会保留原数据库并自动重试。\n错误类别  "
            + m.get("error", "UNKNOWN")
        )
        self.retry.show()
        self.repair.setVisible(bool(m.get("can_repair")))
        self.tray.setIcon(status_icon("GRAY"))
        self.menu_status.setText("监测暂停 · 本地数据暂不可用")
        self.tray.setToolTip("IP 健康监测 · 监测暂停")
        self.tray_color = None
        self.status.setText("正在等待本地数据恢复")
        if self.tray_start and self.last_error != m.get("error") and not self.testing:
            self.open_main()
        self.last_error = m.get("error")

    def render(self, m):
        if "error" in m:
            self.fault(m)
            return
        first = not self.ready
        old_mini = self.model.get("cfg", {}).get("startup", {}).get("mini_window")
        self.model = m
        self.ready = True
        if first:
            self.switch(0)
            if not m["pin"] and not self.testing and not m.get("enhanced",{}).get("observer_on"):
                self.open_main()
                self.engine.post("offer")
        self.nav[1].setText("人工复核" + (" · " + str(len(m["due"])) if m["due"] else ""))
        if self.isVisible() or self.testing:
            self.pages[self.stack.currentIndex()].render(m)
        mini = m["cfg"]["startup"]["mini_window"]
        if first or old_mini != mini:
            self.mini.restore(m.get("lamp_layout"))
            if mini and not self.testing:
                self.mini.render(m)
                self.mini.display()
            else:
                self.mini.hide()
        if self.mini.isVisible():
            self.mini.render(m)
        self.mini_action.setText("暂时隐藏桌面灯" if self.mini.isVisible() else "显示桌面信号灯")
        c = m["colors"]
        color = c["tray"]
        corner = c["topology"] == "YELLOW" or c["environment"] == "YELLOW"
        key = (color, corner, len(m["due"]))
        if self.tray_color != key:
            self.tray.setIcon(status_icon(*key))
            self.tray_color = key
        tip = ["IP 健康监测  ·  " + sf.SIGNAL[color]] + list(m["text"])
        if c["topology"] == "YELLOW":
            tip.append("IPv6 有潜在旁路")
        if m["due"]:
            tip.append(f"{len(m['due'])} 项复核到期")
        tooltip = "\n".join(tip)
        if self.tray.toolTip() != tooltip:
            self.tray.setToolTip(tooltip)
        self.menu_status.setText(sf.SIGNAL[color] + "   ·   " + m["address"])
        if time.monotonic() > self.msg_to:
            if m["startup_problem"]:
                status = "启动快捷方式有变化，请查看设置。"
            elif m["measuring"]:
                status = "正在核验   ·   仅经已确认的本机代理"
            elif m["reason"] != "OK":
                status = sf.RULES.get(m["reason"], "正在核对本机情况")
            elif any(s["limit"]["blocked"] for s in m["series"]):
                status = "有来源暂停，点击其详情查看原因。"
            elif not m["pin"]:
                status = "仅观察，无法受管启动" if m.get("enhanced",{}).get("observer_on") else "未确认前不发送外部请求"
            else:
                left = max(s["remaining"] for s in m["series"][:2])
                status = (
                    "下轮双源核验约在 " + sf.short_time(time.time() * 1000 + left * 1000)
                    if left
                    else "正在安排新核验"
                )
                status += f"    ·    每 {m['cfg']['sources']['geo_interval_min']} 分钟一次"
            self.status.setText(status)
        deadlines = [s["expires"] for s in m["series"] if s["expires"] > time.monotonic()]
        if c["guard"] == "GREEN":
            deadlines.append(m["guard_expires"])
        if deadlines:
            self.expiry.start(max(1, round((min(deadlines) - time.monotonic()) * 1000)))

    def pulse(self):
        if self.shutting:
            if not self.engine.is_alive():
                self.timer.stop()
                self.tray.hide()
                self.app.quit()
            return
        if self.session and win32event.WaitForSingleObject(self.session, 0) == win32event.WAIT_OBJECT_0:
            self.open_main()
        if not self.testing and time.monotonic() - self.last_tray_check > 5:
            self.last_tray_check = time.monotonic()
            if not self.tray.isSystemTrayAvailable() and not self.isVisible():
                self.open_main()
        version = self.engine.model_version
        m = self.engine.latest
        if m:
            if (
                self.forced
                and not self.engine.invalidate.is_set()
                and getattr(self.engine, "epoch", b"").hex()[:12] == m.get("epoch")
            ):
                self.forced = False
            current = stale_model(m, self.forced or self.engine.invalidate.is_set())
            if self.model_id != version or current is not m:
                self.model_id = version
                self.render(current)
        for _ in range(12):
            try:
                topic, a = self.engine.events.get_nowait()
            except queue.Empty:
                break
            self.message(topic, a)

    def shutdown(self):
        if self.shutting:
            return
        self.shutting = True
        self.mini.hide()
        self.hide()
        self.tray.setIcon(status_icon("GRAY"))
        self.tray.setToolTip("正在停止监测")
        self.engine.post("stop")
        if self.testing:
            self.timer.stop()

    def closeEvent(self, event):
        if self.shutting:
            event.accept()
            return
        keep = self.model.get("cfg", {}).get("startup", {}).get("close_to_tray", True)
        if keep and self.tray.isSystemTrayAvailable():
            self.hide()
            event.ignore()
        else:
            event.ignore()
            self.shutdown()
