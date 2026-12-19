"""Windows UI and consent-path regression. No real integrations, browser or proxy."""
import copy, os, time, sys
from pathlib import Path
import pytest
from PySide6.QtCore import Qt,QTimer,QEvent
from PySide6.QtWidgets import QDialog,QApplication,QPushButton
from PySide6.QtTest import QTest
from test_v4_core import runner,check,confirm
import advice,discovery,gate,integration,localdata as ld,monitor,style,ui4,window

@pytest.fixture(scope="module")
def app():
    a=QApplication.instance() or QApplication([])
    a.setQuitOnLastWindowClosed(False)
    style.setup(a,False)
    return a

@pytest.fixture
def page(tmp_path,app,monkeypatch):
    with runner(tmp_path) as (e,h):
        e.cycle()
        w=window.Window(e,testing=True)
        for v in (w,w.mini):v.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        w.render(e.latest)
        calls=[]
        monkeypatch.setattr(e,'post',lambda name,**kw:calls.append((name,kw)))
        try:yield w,e,h,calls
        finally:
            if w.binding:w.binding.reject()
            w.hide()
            w.mini.hide()
            w.app.removeNativeEventFilter(w.natives)
            w.mini.deleteLater()
            w.deleteLater()
            app.sendPostedEvents(None,QEvent.Type.DeferredDelete)
            app.processEvents()

def wizard(w,h):
    d=ui4.Wizard(w,dict(guarded=False,active=False,choices=discovery.redacted(h.candidates())))
    d.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    d.show()
    return d

def test_V01_tun_steps_and_consent(page,app):
    w,e,h,out=page
    d=wizard(w,h)
    assert not d.items.isHidden() and "本机监听" in d.items.currentText() and not h.requests
    d.go.click()
    d.go.click()
    assert [n for n,x in out if n=="wizard_check"]==["wizard_check"]
    assert out[-1][1]["consent"] and out[-1][1]["index"]==0
    p=check(e)
    d.update_state("tested",dict(stamp=p["stamp"],address=ld.masked(p["ip"]),country=p["country"],asn=64501,deadline=p["deadline"]))
    assert d.pages.currentIndex()==1
    d.country.setCurrentIndex(d.country.findData("US"))
    d.go.click()
    assert d.pages.currentIndex()==1
    d.country.setCurrentIndex(d.country.findData("JP"))
    d.go.click()
    assert d.pages.currentIndex()==2 and d.autorun.isChecked() and d.light.isChecked()
    d.go.click();d.go.click()
    name,settings=out[-1]
    assert name=="wizard_save" and not settings['terminal'] and not settings["reputation"] and not settings["launcher"] and 'path' not in settings
    assert sum(cmd=="wizard_save" for cmd,_ in out)==1
    e.command(name,settings)
    e.cycle()
    assert e.latest["colors"]["tray"]!="GREEN"
    e.stable_at=0
    e.read_local(full=True)
    e.publish(e.frame())
    w.render(e.latest)
    for idx in range(4):w.switch(idx)
    assert "日本" in w.pages[0].head.text() and "日本" in w.pages[3].details.text()
    assert w.model["colors"]["guard"]=="NA" and w.model["colors"]["tray"]=="GREEN"
    assert len(h.requests)==2
    d.update_state("wizard_saved",{})
    assert not any(n=="wizard_cancel" for n,_ in out)

def test_V02_observe_no_network_after_restart(page):
    w,e,h,out=page
    d=wizard(w,h)
    d.load(dict(choices=[],guarded=False,active=False))
    assert not d.observe.isHidden() and d.consent.isHidden() and d.items.isHidden()
    d.observe.click()
    e.command(*out[-1])
    e.stop_store()
    e.start_store()
    e.stable_at=0
    e.cycle()
    assert e.latest['enhanced']['observer_on'] and not e.latest['pin'] and not h.requests and not e.wizard_worker
    d.update_state("wizard_saved",{})

def test_V03_preview_ttl_and_release(page,app):
    w,e,h,out=page
    d=wizard(w,h)
    p=check(e)
    d.update_state("tested",dict(stamp=p["stamp"],address=ld.masked(p["ip"]),country="JP",deadline=p["deadline"]))
    d.reveal.setDown(True);d.show_address()
    d.update_state("wizard_ip",dict(ip=p["ip"],stamp="incorrect"))
    assert p["ip"]!=d.address.text()
    d.update_state("wizard_ip",dict(ip=p["ip"],stamp=p["stamp"]))
    assert p["ip"]==d.address.text()
    d.hide_address()
    assert p["ip"]!=d.address.text()
    d.next()
    d.options.terminal.click()
    d.proof["deadline"]=0
    d.tick()
    assert d.pages.currentIndex()==0 and not d.proof and d.options.terminal.isChecked()
    d.reject()
    assert not any(n=="wizard_save" for n,_ in out)

def test_V26_path_explicit_only(page,monkeypatch):
    w,e,h,out=page
    d=wizard(w,h)
    o=d.options
    asked=[]
    def permission(*args):
        asked.append(True)
        return len(asked)>1
    monkeypatch.setattr(ui4,'confirmed',permission)
    assert 'path' not in o.data() and o.path.isHidden()
    o.terminal.click()
    assert 'path' not in o.data() and not o.path.isHidden()
    o.path.click()
    assert not o.path.isChecked() and 'path' not in o.data()
    o.path.click()
    assert o.data()['path'] and o.data()['path_confirm']
    o.terminal.click()
    assert not o.data()['terminal'] and 'path' not in o.data()
    d.reject()

def test_V19_two_click_report(page,monkeypatch):
    w,e,h,out=page
    check(e);w.render(confirm(e))
    selections=iter(["Muse","显示俄罗斯"])
    def choose(d):
        text=next(selections)
        d.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        QTimer.singleShot(0,next(b for b in d.findChildren(QPushButton) if b.text()==text).click)
        return QDialog.exec(d)
    monkeypatch.setattr(ui4.dialogs.Panel,"exec",choose)
    ui4.quick(w)
    command,args=out[-1]
    assert command=="review" and args["country"]=="RU" and args["sid"]=="MUSE" and args["binding"]=="UNKNOWN"
    e.command(command,args)
    e.cycle()
    e.publish(e.frame())
    assert e.latest["colors"]["site"]=='YELLOW' and not gate.verdict(e.latest,'line')['code'] and len(h.requests)==2

def test_V25_live_advice_not_frozen(page,app):
    w,e,h,out=page
    check(e);w.render(confirm(e))
    card=ui4.LiveAdvice(w)
    card.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    card.show()
    app.processEvents()
    old=card.head.text()
    m=copy.deepcopy(w.model)
    m["text"]=("PayPal 分流异常",*m["text"][1:])
    m['colors']['tray']="RED"
    m['enhanced']['hard']=["PAYPAL"]
    m['enhanced']['audit']['items']['PAYPAL'].update(code="DIRECT",rule=1)
    w.render(m)
    card.refresh()
    assert card.head.text()!=old and 'PayPal' in card.why.text() and card.target=="details"
    assert not gate.verdict(m,'line')["code"]
    assert h.ip not in ui4.diagnostics(m) and h.ip not in card.why.text()
    w.render(window.stale_model(m,True))
    card.refresh()
    assert '过期' in advice.guidance(w.model).line
    card.reject()

def test_V02_verified_proxy_only(monkeypatch):
    p=Path(os.environ["SystemRoot"])/"System32"/"cmd.exe"
    with pytest.raises(ValueError):integration.launcher(p,initial=True)
    with pytest.raises(ValueError):integration.launcher(r"\\server\folder\v2rayn.exe",initial=True)
    runs=[]
    monkeypatch.setattr(integration.subprocess,"Popen",lambda *a,**kw:runs.append(kw))
    monkeypatch.setattr(integration,"running",lambda *a:True)
    assert "已运行" in integration.start_once(dict(path="C:\\fake\\v2rayn.exe"))
    monkeypatch.setattr(integration,"running",lambda *a:False)
    monkeypatch.setattr(integration,"registered",lambda *_:True)
    assert "启动项" in integration.start_once(dict(path="C:\\fake\\v2rayn.exe"))
    assert not runs


def test_V41_wizard_checkbox_is_optional_and_must_be_confirmed(page,app,monkeypatch):
    w,e,h,out=page
    offer=dict(guarded=False,active=False,choices=[dict(label="Xray",protocol="http",port=3128,system=False,guarded=False)])
    d=ui4.Wizard(w,offer)
    d.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    d.show()
    d.update_state("tested",dict(stamp="demo",address="…",country="JP",deadline=time.monotonic()+60))
    d.next()
    assert d.pages.currentIndex()==2 and not d.options.protect.isChecked()
    decision=iter([False,True])
    seen=[]
    def choose(parent,title,text,action):
        seen.append(text)
        return next(decision)
    monkeypatch.setattr(ui4,"confirmed",choose)
    d.options.protect.click()
    assert not d.options.protect.isChecked() and "shield_action" not in d.options.data()
    d.options.protect.click()
    assert d.options.protect.isChecked() and d.options.data()["shield_confirm"] is True
    assert all("ipify" in s and "25 秒" in s and "Windows" in s and "移除" in s for s in seen)
    assert not h.requests and not any(c=="wizard_save" for c,v in out)
    d.go.click()
    command,args=out[-1]
    assert command=="wizard_save" and args["shield_action"]=="enable"
    assert not args["terminal"] and "path" not in args and not args["reputation"]
    d.update_state("wizard_saved",{})


@pytest.mark.parametrize("legacy,proto",[(True,"http"),(False,"socks5h")])
def test_V41_no_second_guard_or_socks_only(page,app,monkeypatch,legacy,proto):
    w,e,h,out=page
    d=ui4.Wizard(w,dict(guarded=legacy,active=False,choices=[dict(label="Xray",protocol=proto,port=8888,system=False,guarded=legacy)]))
    d.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    d.show()
    d.update_state("tested",dict(stamp="demo",address="…",country="JP",deadline=time.monotonic()+60))
    d.next()
    monkeypatch.setattr(ui4,"confirmed",lambda *args:pytest.fail("must not prompt"))
    d.options.protect.click()
    assert not d.options.protect.isChecked() and "shield_action" not in d.options.data()
    assert d.options.protect.isEnabled()!=legacy
    assert not h.requests
    d.reject()


def test_V41_settings_remove_and_repair_are_distinct(page,app,monkeypatch):
    import claude_shield as cs
    w,e,h,out=page
    check(e)
    m=copy.deepcopy(confirm(e))
    m["cfg"]["network"]["proxy_url"]="http://127.0.0.1:3128"
    cs.present(m,cs.view("SERVICE",enabled=True,registered=True))
    w.render(m)
    d=ui4.dialogs.Panel(w,"test")
    d.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    o=ui4.Options(d,d.body,m)
    assert o.protect.isChecked() and "shield_confirm" not in o.data()
    monkeypatch.setattr(ui4,"confirmed",lambda *args:False)
    o.protect.click()
    assert o.protect.isChecked() and "shield_action" not in o.data()
    monkeypatch.setattr(ui4,"confirmed",lambda *args:True)
    o.protect.click()
    assert o.data()["shield_action"]=="remove" and o.data()["shield_confirm"]
    o.protect.click()
    assert "shield_action" not in o.data()
    o.repair.click()
    assert o.data()["shield_action"]=="repair"
    assert not any(k=="extra" for k,_ in out)
    w.switch(0)
    assert w.model["colors"]["guard"]=="RED"
    assert advice.guidance(w.model).target=="shield"
    d.reject()
    d.deleteLater()


@pytest.mark.parametrize("status",["OPEN","IDLE","CHANGED","PROBING","SERVICE","UNCOVERED","RETRY"])
def test_V41_reasons_and_desktop_visibility(page,app,status):
    import claude_shield as cs
    w,e,h,out=page
    check(e)
    m=copy.deepcopy(confirm(e))
    value=cs.view(status,enabled=True,count=4,desktop=1,registered=True,expires=time.monotonic()+2,open=status in ("OPEN","RETRY"))
    cs.present(m,value)
    w.render(m)
    for pos in range(4):w.switch(pos)
    lamp=advice.guidance(w.model)
    assert lamp.target=="shield" and h.ip not in str(lamp)
    assert "Claude" in ui4.features(m)
    assert m["colors"]["tray"]==("RED" if status in cs.HARD else "YELLOW" if status=="RETRY" else "GRAY" if status=="PROBING" else "GREEN")
    assert h.ip not in ui4.diagnostics(m)


@pytest.mark.parametrize("desktop,code", [(False, True), (True, False), (True, True)])
def test_V41_coverage_and_user_refresh(page,app,desktop,code):
    import claude_shield as cs
    w,e,h,out=page
    check(e)
    m=copy.deepcopy(confirm(e))
    w.render(m)
    w.pages[0].refresh()
    assert out[-1][0]=="refresh" and not any(name=="shield_warm" for name,_ in out)
    marker="5a"*32
    value=cs.view("IDLE",enabled=True,registered=True,expires=time.monotonic()+2,
                  count=2,desktop=int(desktop),cli=[marker] if code else [])
    cs.present(m,value)
    w.render(m)
    w.switch(0)
    label=w.pages[0].rows[1][1].text()
    assert ("桌面端已登记" in label)==desktop and ("原生 Code 已登记" in label)==code
    assert ui4.coverage(value) in ui4.diagnostics(m)
    assert marker not in label+ui4.diagnostics(m)
    w.pages[0].refresh()
    assert [cmd for cmd,_ in out[-2:]]==["shield_warm","refresh"]
