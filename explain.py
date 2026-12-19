"""In-app next steps. All text is local. Opening settings does not change them."""
import time
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QDialog
import dialogs
import pages
import surface as sf
import incidents
from advice import guidance
from style import P, badge, btn, box, divider, lab, row


def manual_help(ui):
    d=dialogs.Panel(ui,"人工复核怎么填","只记录你已经看到的站点信息。无需特意去登录账号或重复尝试。",538)
    for title,detail in [
        ("1    先选站点","在「人工复核」中双击站点，或选中后点「记录结果」。其他网站可先添加一个简称。"),
        ("2    选你看到的结果","例如 Muse 写明俄罗斯，选「地区不符」，填 RU。只看到验证码、普通 403、语言变化或超时，选「无法确认」。只有页面明确拒绝该地区时才选「明确拒绝该地区」。"),
        ("3    确认实际线路","不确定就保留「出口未核实」。能核实此站实际使用了已绑定的出口才选「已核实固定出口」。确认走了别的 IP 就选「确认另一出口」，只记录历史。"),
        ("4    保存与处理","保存后可在变化记录中查看。已读会保留异常。取得同站同范围正常证据、确认另一条线路或确认误报后，选中对应人工事件点「结案」。自动线路事件只能靠新核验解除。"),
        ("单独看待每个站点","Muse 的记录只影响 Muse。Spur 单独记录匿名代理标记，与国家判断分开。复核到期的数字是提醒，不代表已发生异常。"),
    ]:
        d.body.addWidget(lab(title,"strong",True))
        d.body.addWidget(lab(detail,"muted",True))
    d.actions("我知道了",back=None)
    d.exec()


def make_panel(ui):
    m=ui.model
    a=guidance(m)
    color=m["colors"]["tray"]
    d=dialogs.Panel(ui,"为什么亮灯",f"打开时的状态   ·   {sf.short_time(time.time()*1000)}   ·   按当时的核验结果说明",550)
    r=row(gap=11)
    mark=lab()
    badge(mark,sf.SIGNAL[color],color)
    r.addWidget(mark)
    title=lab(m["text"][0],"lead",True)
    title.setStyleSheet("color:"+P[color][0])
    r.addWidget(title,1)
    d.body.addLayout(r)
    d.body.addWidget(lab(a.why,"",True))
    if not m.get("stalled"):
        obs=[]
        for s in m["series"][:2]:
            detail=(s["country"] if s["kind"]=="OK" else s["value"]) or "待核验"
            if s.get("delta") is not None and s["kind"]=="OK" and a.target in ("time","clock"):
                detail+=f"  {s['delta']:+.1f} 秒"
            obs.append(s["name"]+"  "+detail)
        d.body.addWidget(lab("    ·    ".join(obs),"muted",True))
    d.body.addWidget(divider())
    for title,detail in (("现在怎么做",a.action),("什么时候恢复",a.clear)):
        d.body.addWidget(lab(title,"strong",True))
        d.body.addWidget(lab(detail,"",True))
    if a.target in ("time","clock"):
        d.body.addWidget(lab("「自动设置时间」和「自动设置时区」是两个开关。无需切换时区。本程序不修改系统时间。","muted",True))
    issues=list(dict.fromkeys(r["label"]+" · "+incidents.REASONS.get(r["reason"],"待复核") for r in m["issues"]))
    if len(issues)>1:
        d.body.addWidget(lab("全部未结项    "+"、".join(issues[:5])+(" 等" if len(issues)>5 else ""),"muted",True))
    if m["due"]:
        d.body.addWidget(lab(f"另有 {len(m['due'])} 项人工复核到期，详见「人工复核」。","muted",True))
    if m["colors"]["topology"]=="YELLOW":
        d.body.addWidget(lab("另有 IPv6 候选路径提示，未证实泄漏。这项提示单独显示。","tiny",True))
    limits=[s["limit"]["next"] for s in m["series"][:2]]
    if max(limits)>time.time()*1000:
        d.body.addWidget(lab("两家最早可同时重试    "+sf.short_time(max(limits),True),"tiny",True))
    d.choice=None
    def choose(name):
        d.choice=name
        d.accept()
    actions=row(gap=7)
    actions.addWidget(btn("关闭",d.reject,"flat"))
    if a.target!="overview":
        actions.addWidget(btn("概览",lambda:choose("overview"),"flat"))
    actions.addStretch()
    if a.target=="time":
        actions.addWidget(btn("已校时，复验",lambda:choose("clock")))
    if a.target=="clock":
        actions.addWidget(btn("打开日期和时间",lambda:choose("time")))
    d.primary=btn(a.button,lambda:choose(a.target),"main")
    actions.addWidget(d.primary)
    d.outer.addLayout(actions)
    d.epoch=m["epoch"]
    return d


def show(ui):
    if ui.shutting:
        return
    if not ui.ready:
        ui.open_main()
        return
    if ui.app.activeModalWidget() is not None:
        ui.app.activeModalWidget().raise_()
        return
    ui.pulse()
    if not ui.ready:
        ui.open_main()
        return
    from ui4 import LiveAdvice
    d=LiveAdvice(ui) if ui.model.get("enhanced") else make_panel(ui)
    d.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint,True)
    if not d.exec():
        return
    t=d.choice
    if t=="time":
        if not QDesktopServices.openUrl(QUrl("ms-settings:dateandtime")):
            ui.open_main(0)
            ui.toast("请在 Windows 设置中打开「时间和语言 → 日期和时间」。")
        return
    ui.open_main({"overview":0,"history":2,"settings":3,"review":1}.get(t,0))
    if not ui.ready:
        return
    if t=="clock":
        if dialogs.confirm(ui,"校时后重新核验",
            "请先对照可信时间，确认电脑时间已经正确。继续后将按原网络设置请求两家核验，仍遵守每家最短间隔、额度和等待期限。只有取得有效结果才会解除时间暂停。","已确认时间，复验"):
            ui.engine.post("confirmed_clock",confirmed=True,epoch=d.epoch)
    elif t=="shield":
        import ui4
        ui4.settings(ui)
    elif t=="details":
        import ui4
        ui4.details(ui)
    elif t=="network":
        pages.inspect_network(ui)
    elif t.startswith("source"):
        pages.inspect_source(ui,int(t[-1]))
    elif t in ("refresh","bind"):
        ui.engine.post("refresh" if t=="refresh" else "offer")
