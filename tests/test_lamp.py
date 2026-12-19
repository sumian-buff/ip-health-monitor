"""Offline checks of click/drag, error guidance, clock confirmation and safe startup."""
from conftest import *
from concurrent.futures import ThreadPoolExecutor
from engine import Engine
from fakes import FakeHost
from test_engine import done, until
from PySide6.QtCore import Qt, QPoint, QRect, QSize
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
import advice, explain, lamp, style, window


@pytest.fixture(scope="module")
def qt():
    app=QApplication.instance() or QApplication([])
    app.setQuitOnLastWindowClosed(False)
    style.setup(app,False)
    return app


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    root=tmp_path_factory.mktemp("base")
    host=FakeHost(root)
    e=Engine(root,host)
    e.start()
    try:
        until(lambda:e.latest)
        e.stable_at=0
        until(lambda:e.latest.get("colors",{}).get("tray")=="GREEN",5)
        return copy.deepcopy(e.latest)
    finally:
        done(e)


def test_light(qt,tmp_path):
    host=FakeHost(tmp_path)
    e=Engine(tmp_path,host)
    e.start()
    try:
        until(lambda:e.latest)
        e.stable_at=0
        until(lambda:e.latest.get("colors",{}).get("tray")=="GREEN")
        ui=window.Window(e,testing=True)
        ui.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        ui.mini.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        ui.pulse()
        assert ui.model["cfg"]["startup"]["mini_window"]
        cli=ui.mini
        cli.display()
        cli.render(ui.model)
        assert cli.width()==186 and cli.height()==66 and cli.color=="GREEN"
        assert cli.windowFlags() & Qt.WindowType.WindowStaysOnTopHint
        assert cli.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        assert "登录" not in cli.label
        assert not cli.grab().isNull()
        clicks=[]
        ui.show_advice=lambda:clicks.append("click")
        QTest.mouseClick(cli,Qt.MouseButton.LeftButton,pos=QPoint(20,20))
        assert clicks==["click"]
        start=cli.pos()
        QTest.mousePress(cli,Qt.MouseButton.LeftButton,pos=QPoint(95,30))
        QTest.mouseMove(cli,QPoint(20,20),20)
        QTest.mouseRelease(cli,Qt.MouseButton.LeftButton,pos=QPoint(20,20))
        assert clicks==["click"] and cli.pos()!=start
        cli.compact()
        assert cli.width()==38
        until(lambda:(ld.read_layout(tmp_path) or {}).get("tiny"))
        assert ld.read_layout(tmp_path)==dict(x=cli.x(),y=cli.y(),tiny=True)
        ui.toggle_mini()
        assert not cli.isVisible()
        ui.reset_lamp()
        assert cli.isVisible() and cli.tiny
        cli.compact()
        assert cli.width()==186
        ui.fault({"error":"test"})
        assert cli.isVisible() and cli.color=="GRAY" and cli.label=="监测暂停"
        ui.shutdown()
        ui.app.removeNativeEventFilter(ui.natives)
        ui.deleteLater()
        qt.processEvents()
        assert len(host.requests)==2
    finally:
        done(e)


@pytest.mark.parametrize("pos,expected",[
    ((-4400,-14),(-1920,0)),((-99,930),(-186,924)),((-555,125),(-555,125))])
def test_constrain(pos,expected):
    assert lamp.constrain(QRect(-1920,0,1920,990),QPoint(*pos),QSize(186,66))==QPoint(*expected)


@pytest.mark.parametrize("bad",[None, {"x":1}, {"x":None,"y":2}, {"x":2**32,"y":0},{"x":False,"y":44}])
def test_bad_position(tmp_path,bad):
    with pytest.raises(ValueError):ld.save_layout(tmp_path,bad)
    (tmp_path/"lamp.json").write_bytes(b'{broken')
    assert ld.read_layout(tmp_path) is None


def test_settings_state(sample):
    m=copy.deepcopy(sample)
    m["clock_service"]={"pacific":True,"mode":"disabled"}
    m["x"]["clock"]="YELLOW"
    m["colors"].update(route="YELLOW",tray="YELLOW")
    for s in m["series"]:s["delta"]=87.2
    a=advice.guidance(m)
    assert a.line=="时钟慢约 87 秒" and a.target=="time"
    assert "太平洋" in a.action and "已停用" in a.action and "30 秒" in a.clear
    assert "美国" in a.label and "两家" in a.why
    m["x"]["paired"]=False
    assert "美国" not in advice.guidance(m).label and "87" not in advice.guidance(m).line
    m["series"][0]["limit"].update(blocked=True,clock=1,state="CLOCK_HOLD")
    assert advice.guidance(m).target=="clock"
    m["series"][1]["kind"]="TLS_INVALID"
    assert advice.guidance(m).target=="source1"


@pytest.mark.parametrize("scenario,target",[
    ("guard","network"),("stale","overview"),("exit","network"),("denial","review"),
    ("limited","source0"),("no_pin","bind"),("normal","overview"),("new_exit","network"),
    ("russia","history"),("token","settings"),("temporary","source1"),("prior","refresh")])
def test_relevant_guidance(sample,scenario,target):
    m=copy.deepcopy(sample)
    if scenario=="guard":
        m["colors"].update(guard="RED",tray="RED")
    if scenario=="stale":
        m=window.stale_model(m,force=True)
    if scenario=="exit":m["reason"]="GUARD_EXIT"
    if scenario=="denial":
        m["issues"]=[dict(origin="MANUAL",severity="RED",label="Muse")]
        m["colors"].update(site="RED",tray="RED")
    if scenario=="limited":
        m["colors"].update(route="GRAY",tray="GRAY")
        m["series"][0]["limit"]["state"]="SERVER_HOLD"
    if scenario=="no_pin":m["pin"]=False
    if scenario=="new_exit":m["series"][0]["kind"]="EXIT_CHANGED"
    if scenario=="russia":
        m["series"][0]["country"]="RU"
        m["colors"].update(route="YELLOW",tray="YELLOW")
    if scenario=="token":m["series"][1]["limit"].update(blocked=True,token=True)
    if scenario=="temporary":
        m["series"][1]["kind"]="TIMEOUT"
        m["colors"].update(route="GRAY",tray="GRAY")
    if scenario=="prior":
        m["colors"].update(route="YELLOW",tray="YELLOW")
        m["recovery"]=True
    a=advice.guidance(m)
    assert a.target==target and a.action and a.clear and a.why
    assert ADDR not in str(a)


def test_clock_needs_both_samples(h):
    a=lambda n:dict(kind="OK",country="US",delta=n)
    assert h.pair(a(87),a(88)).tray=="YELLOW"
    h.step()
    assert h.pair(a(None),a(0)).tray=="YELLOW" and not h.good
    h.step()
    assert h.pair(a(30),a(-30)).tray=="YELLOW" and h.good
    h.step()
    assert h.pair(a(1),a(0)).tray=="GREEN"


@pytest.fixture
def clock(tmp_path):
    host=FakeHost(tmp_path)
    e=Engine(tmp_path,host)
    with ThreadPoolExecutor(max_workers=1) as e.pool:
        try:
            e.start_store()
            e.stable_at=0
            e.read_local(full=True)
            e.db(limits.clock_hold,ld.now())
            e.clock_bad=True
            e.update_limits()
            yield e,host
        finally:e.stop_store()


def confirm(e):
    e.command("confirmed_clock",dict(confirmed=True,epoch=e.epoch.hex()[:12]))


def test_clock_confirmation(clock):
    e,host=clock
    assert not e.plan() and not e.plan(manual=True)
    with pytest.raises(ValueError):e.command("confirmed_clock",dict(epoch="invalid",confirmed=True))
    with pytest.raises(ValueError):e.command("confirmed_clock",dict(epoch=e.epoch.hex()[:12]))
    assert not host.requests
    confirm(e)
    assert e.pending==[("CLOUDFLARE",True),("IPINFO_PUBLIC",True)]
    for i in range(2):
        e.dispatch_at=0
        e.launch()
        e.flight[0].result(timeout=2)
        e.finish()
    assert len(host.requests)==2
    assert judgement.view(e.frame(),e.opened)[0]["paired"]
    for k in ("CF","IPINFO"):
        assert e.limit[k]["state"]=="RUN" and not e.limit[k]["clock"]
    assert e.limit["PROXY_V6"]["state"]=="CLOCK_HOLD"
    confirm(e)
    assert not e.pending


@pytest.mark.parametrize("cause",["SECURITY_HOLD","PAUSED","SERVER_HOLD","deadline","closed"])
def test_clock_confirmation_cannot_bypass(clock,cause):
    e,host=clock
    if cause=="closed":host.mode="CLOSED"
    elif cause=="deadline":e.deadlines["IPINFO"]=time.monotonic()+100
    else:
        def other(db):
            with ledger.write_tx(db):
                db.execute("UPDATE source_limit SET state=? WHERE bucket='IPINFO'",(cause,))
        e.db(other)
    confirm(e)
    assert not e.pending and not host.requests


def test_clock_partial_error(clock):
    e,host=clock
    host.location=["US","TLS_INVALID"]
    confirm(e)
    for i in range(2):
        e.dispatch_at=0
        e.launch()
        e.flight[0].result(timeout=2)
        e.finish()
    assert e.limit["CF"]["state"]=="RUN"
    assert e.limit["IPINFO"]["blocked"]
    assert judgement.view(e.frame(),e.opened)[1].tray=="RED"
