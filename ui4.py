"""Visible consent, local-only evidence and guided actions in the desktop client."""
from __future__ import annotations
import secrets, subprocess, time
from pathlib import Path
from PySide6.QtCore import Qt,QTimer,QEvent,QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QApplication,QDialog,QWidget,QCheckBox,QGridLayout,QFileDialog,QStackedWidget,QLineEdit,QComboBox
import contract,dialogs,incidents,integration,localdata as ld,pathlinks,surface as sf
from style import box,btn,card,divider,lab,row,scroll,badge,P

def confirmed(parent,title,text,yes):
    d=dialogs.Panel(parent,title,w=476)
    d.body.addWidget(lab(text,"",True))
    r=row()
    r.addStretch()
    no=btn("取消",d.reject)
    ok=btn(yes,d.accept,"main")
    r.addWidget(no)
    r.addWidget(ok)
    d.outer.addLayout(r)
    no.setDefault(True)
    no.setFocus()
    ok.setAutoDefault(False)
    d.fit()
    return bool(d.exec())

def choice(text,checked=False):
    w=QCheckBox(text)
    w.setChecked(checked)
    return w

def coverage(guard):
    if not guard.get("count"):
        return "覆盖范围待核实"
    desktop = "已登记" if guard.get("desktop") else "未识别"
    code = "已登记" if guard.get("cli") else "未识别"
    return f"桌面端{desktop} · 原生 Code {code}"


def location(key):
    return contract.COUNTRIES.get(key,"未确定")+"  "+key

def opt_label(caption,desc,layout,checked=False):
    c=choice(caption,checked)
    layout.addWidget(c)
    l=lab(desc,'tiny',True)
    l.setContentsMargins(24,0,0,2)
    layout.addWidget(l)
    return c

class Options:
    def __init__(self,parent,layout,model):
        self.parent=parent
        x=model.get('cfg',{}).get('extras',{})
        e=model.get("enhanced",{})
        self.guard=e.get("shield",{})
        self.legacy=e.get("guarded",False) and not self.guard.get("registered")
        self.was_on=bool(self.guard.get("enabled"))
        self.operation=None
        self.protocol=model.get("cfg",{}).get("network",{}).get("proxy_url","").split(":")[0]
        self.protect=choice("启用 Claude 网络保护",self.was_on)
        self.protect.setObjectName("claudeProtection")
        self.protect.clicked.connect(self.shield_choice)
        layout.addWidget(self.protect)
        self.summary=lab("","tiny",True)
        self.summary.setContentsMargins(24,0,0,2)
        layout.addWidget(self.summary)
        self.set_scope(self.legacy,self.protocol)
        if self.was_on and not isinstance(parent,Wizard):
            if self.guard.get("hint"):layout.addWidget(lab(self.guard["hint"],"muted",True))
            actions=row()
            if self.guard.get("state") not in ("CONFLICT","WORKING","FOREIGN"):
                self.repair=btn("修复或更新保护",self.shield_repair)
                actions.addWidget(self.repair)
                if self.guard.get("registered"):
                    actions.addWidget(btn("提前核验 Claude",self.shield_warm))
            actions.addStretch()
            layout.addLayout(actions)
        layout.addWidget(divider())
        self.rep=opt_label("每天查一次网络标记", "IPQuery 会看到代理公网 IP。每 24 小时最多尝试一次，无需密钥。",layout,x.get("reputation",False))
        self.helper=opt_label("登录时帮我启动代理","只代开你确认过的客户端，已有启动项时跳过。",layout,x.get('proxy_autostart',False))
        self.helper.clicked.connect(self.pick)
        self.selected=None
        self.terminal=opt_label("我使用终端","在开始菜单添加「打开检查终端」。可检查 Claude Code 和 Codex CLI。",layout,x.get("terminal",False))
        self.owned=model.get("enhanced",{}).get("path_owned",False)
        self.path=choice("将 ipcheck 目录加入当前用户 PATH",self.owned)
        self.path.clicked.connect(self.ask_path)
        self.terminal.toggled.connect(self.toggle)
        self.path_changed=False
        self.toggle()
        self.path.setToolTip("仅在你另行确认后更改。已打开的终端或 VS Code 需重开。")
        layout.addWidget(self.path)
    def set_scope(self,legacy,protocol):
        self.protocol=protocol
        self.legacy=bool(legacy and not self.guard.get("registered"))
        disabled=self.legacy or self.guard.get("state") in ("WORKING","FOREIGN")
        self.protect.setEnabled(not disabled)
        if self.legacy:
            self.protect.setChecked(False)
            self.operation=None
            text="已接入独立守护。这里保留原保护，不重复安装。"
        elif self.was_on:
            text=self.guard.get("title","正在核对")+"。"+self.guard.get("action","")
            if self.guard.get("count"):
                text+=" "+coverage(self.guard)+"。"
        else:
            text="仅限已识别的 Windows 桌面端及原生 Claude Code。需管理员确认，使用期间经代理向 ipify 核对出口。"
            if protocol=="socks5h":text="这条线路使用 SOCKS。要启用 Claude 保护，请改选代理的 HTTP 或混合端口。"
        self.summary.setText(text)
    def confirm_scope(self,action):
        if action=="remove":
            return confirmed(self.parent,"移除 Claude 网络保护？",
                 "请先退出 Claude。保存并通过 Windows 管理员确认后，将移除本版服务和专用过滤规则。此后 Claude 可按系统设置自行联网。普通监测和已有独立守护保持原样。",
                 "确认移除")
        if self.legacy or self.protocol!="http":
            self.parent.warn("请返回第一步选择 HTTP 或混合端口。普通监测可继续使用当前线路。")
            return False
        return confirmed(self.parent,"仅允许 Claude 使用已确认的代理？",
            "请先退出 Claude。保存后需在 Windows 权限窗口点「是」。将安装自动启动的本机服务，按当前用户和已识别程序添加专用出站规则。\n\n"
            "首次、提前核验及使用期间会经代理向 ipify 核对出口，使用中约 25 秒一次。出口变化或监测器退出后会撤回临时放行。不会代登录、改系统代理或关闭进程。\n\n"
            "只允许连接本机 HTTP 代理端口。纯 TUN、其他本机端口和部分插件可能无法连接。浏览器、WSL、Node.js 和其他子工具不在保护范围。更新后请核对覆盖情况。\n\n"
            "可在这里取消勾选并保存，按提示移除本版规则。",
            "同意并在保存后应用")
    def shield_choice(self,on):
        if on==self.was_on:
            self.operation=None
            return
        action="enable" if on else "remove"
        if self.confirm_scope(action):
            self.operation=action
        else:
            self.operation=None
            self.protect.setChecked(self.was_on)
    def shield_repair(self):
        if self.confirm_scope("repair"):
            self.operation="repair"
            self.protect.setChecked(True)
            self.parent.warn("已选择更新保护。请点「保存可选功能」应用。")
    def shield_warm(self):
        ui=self.parent.parentWidget()
        if ui:
            ui.engine.post("shield_warm")
            self.parent.reject()
            ui.open_main(0)
    def before_binding(self):
        if self.was_on and self.protect.isChecked() and not self.legacy:
            if not self.confirm_scope("repair"):return False
            self.operation="repair"
        if self.protect.isChecked() and self.protocol!="http":
            self.parent.warn("保护需要本机 HTTP 代理。请返回上一步选择，或取消本次保护选项。")
            return False
        return True
    def pick(self,on):
        self.selected=None
        if not on:return
        file,_=QFileDialog.getOpenFileName(self.parent,"选择已打开的代理客户端","","代理程序 (*.exe)",options=QFileDialog.Option.DontUseNativeDialog)
        if file:
            try:
                data=integration.launcher(file,initial=True)
                if confirmed(self.parent,"允许登录时启动这个代理？",data['path']+"\n\n已核对签名和运行中的程序。只按这个版本和路径启动一次，程序更新后需重新确认。","允许代启动"):
                    self.selected=data
                    return
            except Exception:
                self.parent.warn("未能核实正在运行的已签名客户端。可使用代理自己的登录启动功能。")
        self.helper.setChecked(False)
    def ask_path(self,checked):
        if checked==self.owned:
            self.path_changed=False
            return
        if checked and not self.terminal.isChecked():
            self.path.setChecked(False)
            return
        if checked:
            ok=confirmed(self.parent,"将 ipcheck 目录加入当前用户 PATH？",
                "仅追加以下目录，保存后生效。其他用户和系统 PATH 不变。卸载时只移除本程序添加的这一项。\n\n"+str(pathlinks.command().parent)+"\n\n请完全退出再打开 Windows Terminal 或 VS Code。","确认加入 PATH")
        else:
            ok=confirmed(self.parent,"移除本程序的 PATH 条目？","仅移除安装记录中对应的目录。其他条目保持原样。","确认移除")
        self.path_changed=ok
        if not ok:self.path.setChecked(self.owned)
    def toggle(self,*_):
        terminal=self.terminal.isChecked()
        if not terminal and not self.owned:
            self.path.setChecked(False)
            self.path_changed=False
        self.path.setVisible(terminal or self.owned)
    def data(self):
        d=dict(terminal=self.terminal.isChecked(),reputation=self.rep.isChecked())
        if self.operation and not self.legacy:
            d.update(shield_confirm=True,shield_action=self.operation)
        if self.selected:d["launcher"]=self.selected
        elif not self.helper.isChecked():d["launcher"]=None
        if self.path_changed and (self.terminal.isChecked() or not self.path.isChecked()):
            d.update(path=self.path.isChecked(),path_confirm=True)
        return d

class Wizard(QDialog):
    def __init__(self,ui,offer):
        super().__init__(ui)
        self.ui=ui
        self.sent=False
        self.busy=False
        self.finished_ok=False
        self.proof=None
        self.revealing=False
        self.trial=False
        self.setWindowTitle("设置线路  ·  IP 健康监测")
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint,False)
        self.setObjectName("wizard")
        self.resize(min(554,self.screen().availableGeometry().width()-26),min(610,self.screen().availableGeometry().height()-48))
        self.setMinimumSize(404,330)
        outer=box(self,pad=(22,20,22,18),gap=12)
        bar=row()
        self.step_title=lab("","brand")
        bar.addWidget(self.step_title)
        bar.addStretch()
        self.mode=lab("","tiny")
        bar.addWidget(self.mode)
        outer.addLayout(bar)
        self.head=lab("","title",True)
        outer.addWidget(self.head)
        self.pages=QStackedWidget()
        outer.addWidget(self.pages,1)
        stages=[]
        for _ in range(3):
            w=QWidget()
            v=box(w,pad=(0,0,8,0),gap=10)
            c,l=card(17,10)
            stages.append(l)
            v.addWidget(c)
            v.addStretch()
            self.pages.addWidget(scroll(w))
        a,b,c=stages
        self.prompt=lab("","lead",True)
        a.addWidget(self.prompt)
        self.items=QComboBox()
        self.items.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.items.setMinimumContentsLength(12)
        a.addWidget(self.items)
        a.addWidget(lab("只开 TUN 也可以选本机端口。想用 Claude 保护，请选 HTTP（含混合端口）。","muted",True))
        self.more=btn("手动选择本地端口",self.manual,"link")
        a.addWidget(self.more)
        self.edit=QLineEdit()
        self.edit.setPlaceholderText("http://127.0.0.1:端口 或 socks5h://127.0.0.1:端口")
        self.edit.setMaxLength(40)
        self.edit.hide()
        a.addWidget(self.edit)
        a.addWidget(divider())
        self.consent=lab("将通过所选代理访问 Cloudflare 和 IPinfo。两家会看到公网 IP，不会收到账号或浏览器资料。","",True)
        a.addWidget(self.consent)
        self.observe=btn("仅在本机查看",lambda:self.watch(False),"link")
        a.addWidget(self.observe)
        self.monitor=btn("同意联网，仅观察这条线",lambda:self.watch(True),"link")
        a.addWidget(self.monitor)
        self.place=lab("","hero",True)
        b.addWidget(self.place)
        self.address=lab("","mono",True)
        b.addWidget(self.address)
        self.reveal=btn("按住查看完整地址",lambda:None)
        self.reveal.pressed.connect(self.show_address)
        self.reveal.released.connect(self.hide_address)
        self.reveal.installEventFilter(self)
        b.addWidget(self.reveal)
        b.addWidget(divider())
        b.addWidget(lab("这是你原本要用的国家和固定线路吗？","lead",True))
        self.country=dialogs.combo({k:location(k) for k in sorted(contract.COUNTRIES)})
        b.addWidget(self.country)
        b.addWidget(lab("如果平时的线路不同，先返回检查代理。确认后还要在下一步保存。","muted",True))
        self.archive=lab("保存会归档原线路及其未结记录，保留历史。","muted",True)
        b.addWidget(self.archive)
        start=ui.model.get('cfg',{}).get('startup',{})
        self.autorun=choice("登录后自动检查",start.get('user_sign_in',True))
        self.light=choice("显示桌面灯",start.get('mini_window',True))
        c.addWidget(self.autorun)
        c.addWidget(self.light)
        c.addWidget(lab("短暂故障会自动复查。安全暂停需你确认。","muted",True))
        c.addWidget(divider())
        c.addWidget(lab("可选功能   ·   随时在设置中撤销","strong"))
        self.options=Options(self,c,ui.model)
        self.hint=lab("","muted",True)
        outer.addWidget(self.hint)
        line=row()
        self.cancel=btn("取消",self.reject,"flat")
        self.back=btn("上一步",self.prev)
        self.go=btn("下一步",self.next,"main")
        line.addWidget(self.cancel)
        line.addStretch()
        line.addWidget(self.back)
        line.addWidget(self.go)
        for button in self.findChildren(type(self.go)):button.setAutoDefault(False)
        outer.addLayout(line)
        self.timer=QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self.tick)
        self.timer.start()
        self.load(offer)
    def warn(self,text):
        self.hint.setText(text)
        self.hint.setVisible(bool(text))
    def load(self,offer):
        self.offer=offer
        self.proof=None
        self.busy=False
        self.mode.setText("Claude 守护已接入" if offer["guarded"] else "通用模式")
        self.prompt.setText("选择平时用的代理" if offer["choices"] else "还没找到可核实的本地端口")
        self.items.clear()
        for v in offer["choices"]:
            self.items.addItem(f"{v['label']}   ·   {v['protocol'].upper()}   ·   {v['port']}"+("   ·   系统代理" if v['system'] else "   ·   本机监听"))
        self.items.setVisible(bool(self.items.count()))
        self.consent.setVisible(bool(self.items.count()))
        self.archive.setVisible(offer["active"])
        self.observe.setVisible(not offer["active"])
        self.monitor.setVisible(bool(self.items.count()) and not (offer['guarded'] or offer['active']))
        self.edit.clear()
        self.edit.hide()
        self.stage(0)
    def stage(self,n):
        if n==2:
            index=self.selected()
            proto=self.offer['choices'][index]['protocol'] if index>=0 else ""
            self.options.set_scope(self.offer["guarded"],proto)
        self.hide_address()
        self.warn("")
        self.mode.setText("Claude 守护已接入" if self.offer["guarded"] else "通用模式")
        self.pages.setCurrentIndex(n)
        height=(500,480,580)[n]
        self.resize(self.width(),min(height,self.screen().availableGeometry().height()-52))
        self.step_title.setText(f"{n+1}  /  3    设置线路")
        self.head.setText(("找到你的代理","两家看到了同一个出口","以后怎么运行")[n])
        self.go.setText((("同意并检查这条线" if not self.trial else "已处理，同意复验一次") if self.items.count() else "我已打开代理，重新查找","是，记住这条线","保存并开始")[n])
        self.back.setText(("重新查找","线路不对 / 我不确定","上一步")[n])
        self.back.setVisible(bool(n or self.items.count()))
        self.lock(False)
    def manual(self):
        self.edit.setVisible(self.edit.isHidden())
        if not self.edit.isHidden():self.edit.setFocus()
    def selected(self):
        if self.edit.isHidden():return self.items.currentIndex()
        url=self.edit.text().strip()
        for i,v in enumerate(self.offer["choices"]):
            if url==f"{v['protocol']}://127.0.0.1:{v['port']}":return i
        self.warn("未能核实此端口的代理归属和协议。请检查代理并重新查找。")
        return -1
    def watch(self,consent):
        i=self.selected() if consent else -1
        if consent and i<0:return
        self.lock(True)
        self.ui.engine.post("wizard_observe",index=i,consent=consent)
    def lock(self,locked):
        self.busy=locked
        self.pages.setEnabled(not locked)
        self.go.setEnabled(not locked)
        self.back.setEnabled(not locked)
        self.cancel.setEnabled(not self.sent)
    def prev(self):
        if self.busy:return
        if self.pages.currentIndex()==2:self.stage(1)
        else:
            self.lock(True)
            self.ui.engine.post("wizard_reload")
    def next(self):
        if self.busy:return
        n=self.pages.currentIndex()
        if n==0:
            if not self.items.count():
                self.prev()
                return
            idx=self.selected()
            if idx<0:return
            self.lock(True)
            self.warn("正在通过所选代理依次核对两家的结果…")
            self.ui.engine.post("wizard_check",index=idx,consent=True,trial=self.trial)
        elif n==1:
            if not self.proof or self.proof["country"]!=self.country.currentData():
                self.warn("选择的国家与本次结果不同。先切回预期线路，再重新检查。")
                return
            self.stage(2)
        elif self.proof:
            if not self.options.before_binding():return
            self.sent=True
            self.lock(True)
            self.warn("正在核实本机状态并保存…")
            self.ui.engine.post('wizard_save',stamp=self.proof['stamp'],country=self.country.currentData(),
                                startup=self.autorun.isChecked(),lamp=self.light.isChecked(),**self.options.data())
    def update_state(self,topic,a):
        if self.finished_ok:return
        if topic=='wizard':self.load(a)
        elif topic=='tested':
            self.proof=a
            self.trial=False
            self.place.setText(location(a['country']))
            dialogs.pick(self.country,a['country'])
            self.stage(1)
        elif topic=='wizard_ip' and self.revealing and self.proof and a.get("stamp")==self.proof['stamp'] and self.reveal.isDown():
            self.address.setText(a['ip'])
        elif topic=='wizard_saved':
            self.finished_ok=True
            self.accept()
        elif topic=='wizard_error':
            self.sent=False
            self.trial=bool(a.get('trial'))
            self.stage(0)
            self.proof=None
            self.address.clear()
            self.warn(a['text'])
    def show_address(self):
        if not self.proof:return
        self.revealing=True
        self.ui.engine.post('wizard_reveal',stamp=self.proof['stamp'])
        QTimer.singleShot(10000,self,self.hide_address)
    def hide_address(self):
        self.revealing=False
        if self.proof:self.address.setText(self.proof["address"]+("    ·    AS"+str(self.proof['asn']) if self.proof.get('asn') else ""))
        else:self.address.clear()
    def eventFilter(self,obj,ev):
        if obj is self.reveal and ev.type() in (QEvent.Type.Leave,QEvent.Type.FocusOut,QEvent.Type.Hide,QEvent.Type.WindowDeactivate):self.hide_address()
        return super().eventFilter(obj,ev)
    def tick(self):
        if not self.proof or self.busy:return
        sec=max(0,int(self.proof['deadline']-time.monotonic()))
        self.mode.setText(f"本次确认还剩  {sec//60}:{sec%60:02d}")
        if time.monotonic()>=self.proof["deadline"]:self.update_state('wizard_error',dict(text="这轮结果已过期。选项已保留，请重新检查。"))
    def reject(self):
        if not self.sent:super().reject()
    def done(self,v):
        self.timer.stop()
        self.proof=None
        self.address.clear()
        if not self.finished_ok:self.ui.engine.post('wizard_cancel')
        super().done(v)

def handle(ui,topic,a):
    if topic=="wizard" and not ui.binding:
        w=Wizard(ui,a)
        ui.binding=w
        def finished(*_):
            ui.binding=None
            w.deleteLater()
            if w.finished_ok:
                ui.switch(0)
                ui.toast("已保存。本次结果只代表所查线路，网站登录需单独判断。")
        w.finished.connect(finished)
        w.open()
    elif ui.binding:ui.binding.update_state(topic,a)

def summary(e):
    if not e:return ""
    db=e['offline']
    geo={"MATCH":"一致","DRIFT":"有分歧","OFF":"关闭","WAIT":"等待地址","EMPTY":"未收录","ERROR":"不可用","EXPIRED":"已过期"}
    rep=e["rep"]
    risk=("有网络标记" if rep.get('flagged') else "已查，请看详情") if rep['status']=="OK" else {"OFF":"未开启","WAIT":"等候核验"}.get(rep['status'],"未核实")
    rules=e["audit"]["items"]
    split="请先检查异常" if e['hard'] else "部分未核实" if any(r['code']=='UNKNOWN' for r in rules.values()) else "已核对列出的规则"
    return f"离线国家库 {geo[db['status']]}    ·    网络标记 {risk}    ·    分流 {split}"

def features(m):
    x=m.get("cfg",{}).get("extras",{})
    if not m.get("pin"):return "确认线路后可设置 Claude 保护、离线库、每日网络标记、代理代启动和终端。"
    state=lambda k:"已开启" if x.get(k) else "关闭"
    db=dict(builtin="内置",custom="自选",disabled="关闭").get(x.get("db_mode"),"待设置")
    e=m.get("enhanced",{})
    protection=e.get("shield",{}).get("title","已接入独立守护" if e.get("guarded") else "未启用")
    return f"Claude 保护 · {protection}\n国家库 {db}    ·    IPQuery {state('reputation')}    ·    代理代启动 {state('proxy_autostart')}    ·    终端 {state('terminal')}"

def settings(ui):
    if not ui.model.get("pin"):return
    m=ui.model
    d=dialogs.Panel(ui,"Claude 保护与可选功能","勾选后请点保存。只有变更网络保护才会请求管理员权限。",532)
    opts=Options(d,d.body,m)
    d.body.addWidget(divider())
    r=row()
    r.addWidget(lab("离线国家库","strong"))
    mode=dialogs.combo({"builtin":"DB-IP Lite  ·  随包附带","custom":"本机 MMDB 文件","disabled":"关闭离线对照"},m["cfg"]["extras"]["db_mode"])
    r.addWidget(mode,1)
    def pick_db():
        f,_=QFileDialog.getOpenFileName(d,"选择本机国家库","","国家库 (*.mmdb)",options=QFileDialog.Option.DontUseNativeDialog)
        if f:
            d.file=f
            d.warn("待校验文件  "+Path(f).name)
            dialogs.pick(mode,"custom")
    r.addWidget(btn("选择文件",pick_db))
    d.body.addLayout(r)
    d.file=None
    d.body.addWidget(lab("本机读取，不上传。选择 DB-IP Lite 或 GeoLite2 国家库，不接受远程路径。","tiny",True))
    d.body.addWidget(divider())
    d.body.addWidget(lab("命令也可直接使用，不必更改 PATH。终端环境由你自己的软件设置。","muted",True))
    r=row()
    def open_terminal():
        tool=pathlinks.command()
        if not tool.is_file():return d.warn("请从已安装版本中打开。")
        try:subprocess.Popen([str(tool),"--terminal"],executable=str(tool),cwd=str(tool.parent),creationflags=subprocess.CREATE_NEW_CONSOLE,close_fds=True)
        except OSError:d.warn("无法打开终端，请先检查安装目录。")
    def copy_path():
        QApplication.clipboard().setText("& '"+str(pathlinks.command()).replace("'","''")+"'")
        d.warn("已复制完整 PowerShell 命令，含本机用户目录，请勿转发。")
    r.addWidget(btn("打开检查终端",open_terminal))
    r.addWidget(btn("复制完整命令",copy_path))
    d.body.addLayout(r)
    d.body.addWidget(lab("先输入 ipcheck 查看出口。用 ipcheck --target codex 或 ipcheck --target claude 核对指定工具，不会启动它。","tiny",True))
    def save():
        if mode.currentData()=="custom" and not d.file and m["cfg"]["extras"]["db_mode"]!="custom":
            d.warn("请先选择本机国家库文件。")
            return
        ui.engine.post("extra",revision=m["rev"],db_mode=mode.currentData(),file=d.file,**opts.data())
        d.accept()
    d.actions("保存可选功能",save)
    d.fit()
    d.exec()

def diagnostics(m):
    e=m["enhanced"]
    target=m['cfg']['network']['country']
    text=["IP 健康监测 "+ld.VERSION+" · 本次本机对照","临时地址别名 "+secrets.token_hex(3).upper()+" · 预期 "+location(target),
          "仅对应本程序的本轮固定出口。不能代表网站登录地、账号状态或真实住址。"]
    for s in m["series"][:2]:
        if s['kind']!="OK" or not s.get('country'):
            text.append(s['source']+" 本轮未核实")
            continue
        prev=s.get('previous')
        if prev and s.get('previous_ms'):
            text.append(s["source"]+" 上次 "+sf.short_time(s['previous_ms'],True)+" "+location(prev))
        text.append(s['source']+" 本次 "+sf.short_time(s['captured'],True)+" "+location(s['country']))
    text+=["时间为本机显示时间。","离线库 "+e["offline"]["status"]+" "+e["offline"].get("date",""),
           "IPv6 候选 "+m["x"]["v6"]+" · 仅路由提示","静态分流 "+", ".join(k+" "+v["code"] for k,v in e["audit"]["items"].items())]
    guard=e.get("shield",{})
    if guard.get("enabled"):
        text.append("Claude 保护 "+guard["title"]+" · "+coverage(guard))
    return "\n".join(text)

def external(parent,domain,url):
    if confirmed(parent,"在默认浏览器中查看？",domain+" 会看到浏览器的网络信息，可能沿用登录状态。不会附带地址参数、读取网页或提交任何内容。","打开说明"):
        if not QDesktopServices.openUrl(QUrl(url)):parent.warn("未能打开默认浏览器。")

def corrections(parent):
    d=dialogs.Panel(parent,"查看纠错入口","由你自行核对并决定是否申请更正。网站单独显示异常时，先核对该站的地区来源。")
    for name,url in [("Cloudflare","https://developers.cloudflare.com/network/ip-geolocation/"),("IPinfo","https://ipinfo.io/corrections")]:
        d.body.addWidget(btn(name+" 地区说明",lambda n=name,u=url:external(d,n,u)))
    d.actions("关闭",back=None)
    d.exec()

def details(ui):
    import audit
    m=ui.model
    e=m.get("enhanced")
    if not e:return
    d=dialogs.Panel(ui,"增强检查","只显示已取得的证据。网站分流仅在本机分析，没有主动访问这些站点。",544)
    def section(title,text):
        d.body.addWidget(lab(title,"strong",True))
        d.body.addWidget(lab(text,"muted",True))
    section("离线国家库   ·   "+(m.get("alias") or "尚无地址"),e["offline"]["text"]+("。存在未消除的离线分歧。" if e["prev_drift"] else ""))
    d.body.addWidget(lab("IP Geolocation by DB-IP  ·  https://db-ip.com  ·  CC BY 4.0\n在线地区对照由 Cloudflare、IPinfo（https://ipinfo.io）提供。","tiny",True))
    r=row()
    def copy():
        if "enhanced" not in ui.model:return d.warn("状态正在更新。")
        preview=diagnostics(ui.model)
        if confirmed(d,"核对本次脱敏内容",preview,"确认复制"):
            QApplication.clipboard().setText(preview)
            d.warn("已复制。不含真实地址、用户名、客户端路径或密钥。")
    r.addWidget(btn("复制脱敏说明",copy))
    r.addWidget(btn("查看纠错入口",lambda:corrections(d)))
    d.body.addLayout(r)
    d.body.addWidget(divider())
    rep=e["rep"]
    when=("   ·   "+sf.short_time(rep["at"],True)) if rep.get("at") else ""
    section("IPQuery 网络标记"+when,rep["text"]+"。仅作参考，不能判定某个账号能否使用。")
    if m['cfg']['extras']['reputation'] and e["ipq_pause"] in ("PAUSED","SECURITY_HOLD"):
        def trial():
            if confirmed(d,"仅复验 IPQuery 一次？","检查证书、网络和服务限制后再继续。仍受每 24 小时一次的总额度限制。","已处理，复验一次"):
                ui.engine.post("trial",bucket="REPUTATION",confirmed=True)
                d.accept()
        d.body.addWidget(btn("查看并复验此来源",trial))
    d.body.addWidget(divider())
    rules=e["audit"]
    stamp=sf.short_time(e.get("checked_at") or ld.now(),True)
    section("离线分流   ·   "+("未识别当前规则" if rules["engine"]=="unknown" else rules["engine"])+"   ·   "+stamp,
           "仅分析列出域名的 HTTPS（TCP 443）规则。外部规则集可能未展开，后续跳转、UDP 和其他进程未覆盖。")
    if rules.get("blocked"):
        section("核验请求受限","、".join(rules["blocked"])+" 的规则明确绕行、拒绝或指向不同线路，已暂停相关查询。")
    names=incidents.names(m['cfg'])
    grid=QGridLayout()
    for n,(k,v) in enumerate(rules["items"].items()):
        state=v["code"]
        name=lab(names.get(k,k),"strong")
        name.setToolTip("\n".join(audit.HOSTS[k]))
        grid.addWidget(name,n,0)
        grid.addWidget(lab("第 "+str(v["rule"])+" 条" if v.get("rule") else "—","tiny"),n,1)
        tag=lab()
        badge(tag,audit.NAMES.get(state,"未核实"),"RED" if state in audit.HARD else "GREEN" if state=="PROXY" else "GRAY")
        grid.addWidget(tag,n,2,Qt.AlignmentFlag.AlignRight)
    d.body.addLayout(grid)
    if e["bypass"]:section("系统代理例外","、".join(map(str,e["bypass"]))+"。请核对对应工具。")
    stamp=sf.short_time(e.get("checked_at") or ld.now(),True)
    iface=e.get("iface") or "未识别候选接口"
    v6=m["x"]["v6"]
    summary6="存在非 TUN 路径，应用是否使用它尚未证实。" if v6=="CANDIDATE" else ("本次未看到非 TUN 公网路径，仍需按应用判断。" if v6=="NOT_SEEN" else "暂未完成选路核实。")
    if e.get("legacy_v6"):summary6+=" 代理 IPv6 查询已关闭，旧暂停待核实。"
    section("IPv6 与时区   ·   "+stamp,str(iface)+" · "+summary6+"\n"+e["zone"])
    def steps():
        dlg=dialogs.Panel(d,"核对 IPv6 线路")
        dlg.body.addWidget(lab("1. 在代理中查看是否接管 IPv6，确认节点是否支持。\n2. 换回平常使用的固定线路，等待自动复查。\n3. 仍有疑问时，用人工复核里的 WebRTC 卡片单独核对浏览器。","",True))
        dlg.body.addWidget(btn("复制脱敏诊断",copy))
        dlg.actions("知道了",back=None)
        dlg.exec()
    d.body.addWidget(btn("看检查步骤",steps))
    section("终端连接   ·   "+e["ipc"],e.get("helper_note") or "只响应当前用户和会话。旧状态文件不能用来启动工具。")
    d.actions("知道了",back=None)
    d.fit()
    d.exec()

def quick(ui):
    if not ui.model.get("pin"):
        ui.toast("先确认常用线路，再记录对应站点的问题。")
        return
    d=dialogs.Panel(ui,"在哪里遇到了异常？","第 1 步，选站点或工具。这里只做本地记录，无需登录。",510)
    r=QGridLayout()
    rev=ui.model["rev"]
    def pick(key):
        d.sid=key
        d.accept()
    for i,(k,v) in enumerate(incidents.names(ui.model['cfg']).items()):
        b=btn(v,lambda key=k:pick(key))
        r.addWidget(b,i//2,i%2)
    d.body.addLayout(r)
    d.actions("取消",d.reject,back=None)
    d.fit()
    if d.exec():observed(ui,d.sid,rev)

def observed(ui,site,rev,*,deep=False):
    m=ui.model
    if rev!=m.get('rev') or not m.get("pin"):return
    name=incidents.names(m['cfg'])[site]
    d=dialogs.Panel(ui,name+"  ·  看到了什么？","第 2 步，点现象即保存。只影响这个站点。无法确认时，保留「出口未核实」。",494)
    target=m["cfg"]["network"]["country"]
    d.binding=dialogs.combo({"UNKNOWN":"出口未核实","SAME":"有同站同时的固定出口证据","OTHER":"当时走了另一条线"})
    d.body.addWidget(d.binding)
    d.place=dialogs.combo({"":"显示其他地区时可在这里选国家",**{k:location(k) for k in sorted(contract.COUNTRIES) if k!=target}})
    if site not in ("SPUR","WEBRTC"):d.body.addWidget(d.place)
    d.body.addWidget(divider())
    if site=="SPUR":
        items=[("明确标记为匿名网络","ANONYMOUS",None),("未见匿名标记","NOT_ANONYMOUS",None),("无法查看","UNCERTAIN",None)]
    elif site=="WEBRTC":
        items=[("未见异常","EXPECTED",None),("看到另一公网地址","UNEXPECTED",None),("看不出来","UNCERTAIN",None)]
    else:
        items=[]
        if deep:items.append(("符合预期","EXPECTED",target))
        if target!="RU":items.append(("显示俄罗斯","UNEXPECTED","RU"))
        items.append(("显示其他地区","UNEXPECTED","pick"))
        if not deep:items.extend([("明确说本地区不能用","DENIED",None),("需要验证 / 打不开","UNCERTAIN",None)])
        items.append(("看不出来","UNCERTAIN",None))
    d.saved=False
    def save(result,country):
        if d.saved:return
        d.saved=True
        cc=(d.place.currentData() or None) if country=="pick" else country
        ui.engine.post("review",revision=rev,sid=site,binding=d.binding.currentData(),result=result,country=cc)
        d.accept()
    for text,res,code in items:d.body.addWidget(btn(text,lambda a=res,b=code:save(a,b)))
    d.actions("取消",d.reject,back=None)
    d.fit()
    d.exec()

DEEP={
  "WEBRTC":("浏览器的 WebRTC","BrowserLeaks 会看到浏览器的网络信息。WebRTC 还可能向其他服务器通信，暴露另一条公网路径。","只看能明确辨认的其他公网地址。私有地址、隐藏的名称或没有结果都无法证明泄漏。","https://browserleaks.com/webrtc"),
  "SPUR":("Spur 网络标记","Spur 会看到浏览器的网络信息。","查看是否明确标为匿名代理，不需要复制网页内容。","https://spur.us/context"),
  "GOOGLE":("Google 地区","请自行打开已有的普通页面，核对明确标出的地区和判断来源。","语言、设备定位和账号地区不一定是 IP 的判断。",None)}
def deep(ui):
    if not ui.model.get("pin"):
        ui.toast("先在概览确认线路。")
        return
    rev=ui.model['rev']
    d=dialogs.Panel(ui,"按需复核浏览器","这些检查完全自选。选一个项目先看说明，不会自动打开网页。",482)
    def choose(key):
        d.sid=key
        d.accept()
    for key,v in DEEP.items():d.body.addWidget(btn(v[0],lambda k=key:choose(k)))
    d.actions("关闭",d.reject,back=None)
    if not d.exec():return
    sid=d.sid
    title,warning,steps,url=DEEP[sid]
    a=dialogs.Panel(ui,title,"浏览器可能沿用已有登录状态。本程序不会读取网页、Cookie 或填写内容。",472)
    a.body.addWidget(lab(warning,"strong",True))
    a.body.addWidget(lab(steps,"",True))
    def launch():
        if QDesktopServices.openUrl(QUrl(url)):a.accept()
        else:a.warn("未能打开默认浏览器，请自行查看。")
    if url:a.body.addWidget(btn("打开检查页",launch))
    a.actions("我自己打开")
    if a.exec():observed(ui,sid,rev,deep=True)

class LiveAdvice(dialogs.Panel):
    def __init__(self,ui):
        super().__init__(ui,"为什么亮灯","这里会随实时状态更新。绿灯只说明所查线路符合预期。",528)
        self.ui=ui
        self.choice=None
        self.epoch=0
        bar=row(gap=10)
        self.sign=lab()
        self.head=lab("","lead",True)
        bar.addWidget(self.sign)
        bar.addWidget(self.head,1)
        self.body.addLayout(bar)
        self.why=lab("","",True)
        self.body.addWidget(self.why)
        self.evidence=lab("","muted",True)
        self.body.addWidget(self.evidence)
        self.body.addWidget(divider())
        self.action=lab("","",True)
        self.clear=lab("","muted",True)
        self.body.addWidget(lab("现在怎么做","strong"))
        self.body.addWidget(self.action)
        self.body.addWidget(lab("什么时候恢复","strong"))
        self.body.addWidget(self.clear)
        self.more=choice("显示核验时间与原因")
        self.body.addWidget(self.more)
        self.info=lab("","tiny",True)
        self.info.hide()
        self.more.toggled.connect(self.info.setVisible)
        self.body.addWidget(self.info)
        line=row()
        line.addWidget(btn("关闭",self.reject,"flat"))
        line.addStretch()
        self.secondary=btn("已校时，复验",lambda:self.choose("clock" if self.target=="time" else "time"))
        line.addWidget(self.secondary)
        self.primary=btn("打开概览",lambda:self.choose(self.target),"main")
        line.addWidget(self.primary)
        self.outer.addLayout(line)
        self.refresh()
        self.timer=QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(600)
        self.finished.connect(lambda *_:self.timer.stop())
    def fit(self):
        if isinstance(self.paper.parentWidget(),QDialog):
            self.outer.removeWidget(self.paper)
            self.outer.insertWidget(2,scroll(self.paper),1)
        self.resize(self.width(),min(570,self.screen().availableGeometry().height()-52))
    def choose(self,target):
        epoch=self.epoch
        self.refresh()
        if epoch!=self.epoch or target not in (self.target,"clock" if self.target=="time" else "time" if self.target=="clock" else ""):return
        self.choice=target
        self.accept()
    def refresh(self):
        from advice import guidance
        m=self.ui.model if self.ui.ready else {"error":"UNAVAILABLE"}
        a=guidance(m)
        c=m.get("colors",{}).get("tray","GRAY")
        self.epoch=m.get("epoch")
        self.target=a.target
        self.head.setText(m["text"][0] if m.get("text") else "当前状态不可用")
        badge(self.sign,sf.SIGNAL[c],c)
        self.head.setStyleSheet("color:"+P[c][0])
        self.why.setText(a.why)
        self.action.setText(a.action)
        self.clear.setText(a.clear)
        self.primary.setText(a.button)
        self.primary.setVisible(bool(a.button))
        self.secondary.setVisible(a.target in ("time","clock"))
        self.secondary.setText("已校时，复验" if a.target=="time" else "打开日期和时间")

        data=[]; detail=[]
        if not m.get("stalled"):
            for s in m.get("series",[])[:2]:
                data.append(s["name"]+"  "+((s.get("country") if s["kind"]=="OK" else s["value"]) or "待核实"))
                detail.append("  ·  ".join(str(x) for x in (s["name"],sf.short_time(s.get("captured"),True),s["kind"],"AS"+str(s["asn"]) if s.get("asn") else "",s.get("round") or "") if x))
        self.info.setText("\n".join(detail+[m.get("reason","等待检查")]))
        self.evidence.setText("     ".join(data))
