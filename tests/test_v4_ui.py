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
