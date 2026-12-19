"""4.1 fault matrix. All addresses, clocks, service instances and public probes are synthetic."""
import copy
import hashlib
import time
import threading
from concurrent.futures import Future
from types import SimpleNamespace

import pytest
import httpx
import audit
import advice
import claude_shield as cs
import discovery
import gate
import localdata as ld
import shield_bridge as bridge
import sources
import window
from test_v4_core import runner, check, confirm


class Inline:
    def submit(self, func, *args):
        f = Future()
        try:
            f.set_result(func(*args))
        except Exception as e:
            f.set_exception(e)
        return f

    def shutdown(self, **kwargs):
        pass


class Backend:
    identifier = staticmethod(bridge.identifier)
    state = "NONE"
    receipt = None
    active = False
    fault = None
    rc = 0

    def __init__(self):
        self.attempts = []
        self.messages = []

    def registration(self):
        return self.state

    def read_consent(self, root):
        return self.receipt

    def consent(self, root, key, retry=0):
        self.receipt = dict(binding=key, retry=retry) if key else None

    def run_helper(self, action, port, key):
        self.attempts.append((action, port, key))
        if not self.rc:
            self.state = "NONE" if action == "remove" else "PRESENT"
        return self.rc

    def pulse(self, key, port, pid, start, deadline):
        self.messages.append((pid, start, deadline))
        if self.fault == "broken":
            raise OSError()
        state = self.fault or ("OPEN" if deadline > time.monotonic() else "CLOSED")
        return dict(state=state, count=3, desktop=1, cli=["a" * 64], active=self.active, left=4)


@pytest.fixture
def desk(tmp_path):
    with runner(tmp_path) as (engine, host):
        check(engine)
        m=copy.deepcopy(confirm(engine))
        engine.pin["protocol"]="http"
        engine.cfg["network"]["proxy_url"]="http://127.0.0.1:10808"
        m["cfg"]["network"]["proxy_url"]=engine.cfg["network"]["proxy_url"]
        m["enhanced"]["db_drift"]=False
        engine.net.update(listener_pid=123,listener_start=123.0,owner_ok=True)
        back=Backend()
        probes=[]
        plans=[]
        def fake(*args):
            probes.append(args[0]["port"])
            return plans.pop(0) if plans else dict(kind="OK",http_status=200,captured=ld.now())
        c=cs.Controller(engine,backend=back,checker=fake,pool=Inline())
        engine.shield=c
        def cycle(n=1):
            for _ in range(n):
                c.next_message=0
                c.last=c.tick(m,engine.net)
            return c.last
        def switch(action="enable"):
            c.configure(dict(shield_confirm=True,shield_action=action))
            return cycle(5)
        yield SimpleNamespace(e=engine,h=host,c=c,b=back,m=m,probes=probes,plans=plans,cycle=cycle,switch=switch)


def test_default_no_service_no_email_or_checks(desk):
    d=desk
    assert d.cycle(3)["state"]=="OFF" and not d.b.attempts and not d.probes and not d.b.messages
    d.c.configure({"shield_confirm": True})
    with pytest.raises(ValueError):
        d.c.configure({"shield_action":"enable"})
    d.e.guard_real=True
    d.switch()
    assert d.cycle()["state"]=="LEGACY" and not d.b.attempts and not d.probes


@pytest.mark.parametrize("code",[10,11,12,13,14,15,16,17,18,19,20,1223])
def test_no_lease_on_setup_error(desk,code):
    d=desk
    d.b.rc=code
    assert d.switch()["state"]=="OFF"
    assert not d.b.messages and not d.probes and not d.b.receipt
    assert cs.MESSAGES[code]


def test_enrollment_to_open_to_removal(desk):
    d=desk
    current=d.switch()
    assert current["open"] and current["state"]=="OPEN" and current["expires"]>time.monotonic()
    assert d.b.attempts[0][1]==10808 and d.h.ip not in str(d.b.attempts)
    assert d.probes==[10808] and len(d.h.requests)==2
    d.c.warm_until=0
    assert d.cycle(3)["state"]=="IDLE" and not d.b.messages[-1][2]
    assert d.probes==[10808]
    d.b.active=True
    assert d.cycle(5)["open"] and d.probes==[10808,10808]
    assert d.switch("remove")["state"]=="OFF" and not d.b.receipt
    n=len(d.b.messages)
    d.cycle(6)
    assert len(d.b.messages)==n


def test_user_switch_or_damaged_receipt_never_grants(desk):
    d=desk
    d.b.state="PRESENT"
    d.c.refresh()
    assert d.cycle(3)["state"]=="CONSENT" and not d.b.messages and not d.probes
    d.b.receipt={"broken":True}
    d.c.refresh()
    assert d.cycle()["state"]=="CONSENT"
    d.b.receipt={"binding":"c"*64,"retry":0}
    d.c.refresh()
    assert d.cycle()["state"]=="BINDING" and not d.probes
    assert d.switch("repair")["open"]
    d.e.pin["rev"]+=1
    assert d.cycle()["state"]=="BINDING"


@pytest.mark.parametrize("change",["epoch","rev","proxy","static","clock","paused","expired","unknown","pin","latch","bypass","source","port","key","protocol","profile"])
def test_invalidation_closes_permits(desk,change):
    d=desk
    assert d.switch()["open"]
    if change=="rev":d.e.pin["rev"]+=1
    if change=="port":d.e.pin["port"]+=1
    if change=="key":d.e.pin["key"]=b"0"*32
    if change=="protocol":d.e.pin["protocol"]="socks5h"
    if change=="profile":d.e.guard_real=True
    if change=="proxy":d.e.net["owner_ok"]=False
    if change=="epoch":d.m["x"]["epoch"]="INVALID"
    if change=="pin":d.m["x"]["pin"]="PENDING"
    if change=="clock":d.m["reason"]="CLOCK_HOLD"
    if change=="expired":d.m["x"]["paired"]=False
    if change=="unknown":d.m["x"]["proxy"]="UNKNOWN"
    if change=="paused":d.m["colors"]["route"]="RED"
    if change=="latch":d.m["recovery"]=True
    if change=="bypass":d.e.net["bypass"]=["CLAUDE_CODE"]
    if change=="static":d.e.net["audit"]["items"]["CLAUDE_CODE"]["code"]="DIRECT"
    if change=="source":d.e.net["audit"]["blocked"]=["api.ipify.org"]
    n=len(d.b.messages)
    assert not d.cycle(3)["open"] and not d.c.evidence.valid
    assert all(not entry[2] for entry in d.b.messages[n:])
    assert len(d.probes)==1


def test_cancel_removal_keeps_original_lease(desk):
    d=desk
    assert d.switch()["open"]
    d.b.rc=1223
    state=d.switch("remove")
    assert d.b.receipt and d.b.state=="PRESENT" and state["enabled"]


def test_ip_change_requires_two_and_late_reply_is_rejected(desk):
    d=desk
    d.plans.append({"kind":"EXIT_CHANGED"})
    assert d.switch()["state"]=="CHANGED"
    assert d.cycle(2)["state"]=="CHANGED"
    assert not any(x[2] for x in d.b.messages)
    d.c.evidence.next=0
    assert d.cycle(2)["state"]=="RECOVERY"
    assert not d.cycle()["open"]
    d.c.evidence.next=0
    assert d.cycle(4)["open"]
    old=d.c.generation
    d.c.invalidate()
    f=Future()
    f.set_result(dict(kind="OK",http_status=200))
    d.c.work=(old,time.monotonic(),f)
    d.c._collect(time.monotonic())
    assert not d.c.evidence.valid


@pytest.mark.parametrize("state",["PROXY","INVALID","MISSING","UNCOVERED","BINDING","CONFLICT"])
def test_service_refuses_even_if_ip_is_valid(desk,state):
    d=desk
    d.b.fault=state
    result=d.switch()
    assert result["state"]==state and not result["open"] and not d.probes


def test_service_timeout_fails_closed_and_recovers(desk):
    d=desk
    d.b.fault="broken"
    assert d.switch()["state"]=="CHECK"
    d.c.fail_at-=4
    assert d.cycle()["state"]=="SERVICE" and not d.probes
    d.b.fault=None
    assert d.cycle(5)["open"]


def test_one_transient_retry_never_renews_deadline():
    p=cs.Evidence()
    p.accept(dict(kind="OK",http_status=200,captured=1),100,101)
    p.accept(dict(kind="TIMEOUT"),125,131)
    assert p.reason=="RETRY" and p.valid==136 and p.live(135) and not p.live(136)
    p.accept(dict(kind="TIMEOUT"),132,138)
    assert p.reason=="PAUSED" and not p.valid and p.next>138
    p.accept(dict(kind="OK",http_status=200),150,180)
    assert not p.live(180)


def test_server_backoff_no_busy_loop_on_user_click(desk):
    d=desk
    after=ld.now()+120000
    d.plans.append(dict(kind="RATE_LIMIT",server=after))
    assert d.switch()["state"]=="PAUSED" and d.b.receipt["retry"]==after
    d.c.evidence.next=0
    for _ in range(8):
        d.c.warm()
        assert not d.cycle()["open"]
    assert len(d.probes)==1


@pytest.mark.parametrize("state",["IDLE","PROBING","CHANGED","MISSING","PAUSED","SERVICE","BINDING","UNCOVERED","CONFLICT","OPEN"])
def test_cli_checks_protection_independently_and_retracts_stale_data(desk,state):
    d=desk
    value=cs.view(state,enabled=True,registered=True,count=2,desktop=1,cli=["a"*64],
                  open=state=="OPEN",expires=time.monotonic()+3)
    cs.present(d.m,value)
    r=gate.summarize(d.m,"claude",True)
    assert r["shield"] and r["code"]==(0 if state=="OPEN" else 2)
    assert gate.verdict(d.m,"codex",True)["code"]==0
    assert gate.verdict(d.m,"line",True)["code"]==0
    if state=="OPEN":
        stale=window.stale_model(d.m,True)
        assert stale["colors"]["guard"]=="GRAY" and not stale["enhanced"]["shield"]["open"]
        value=d.m["enhanced"]["shield"]
        value["cli"]=[]
        assert gate.verdict(d.m,"claude",True)["code"]==2
        value.update(cli=["a"*64],expires=time.monotonic()-1)
        assert gate.verdict(d.m,"claude",True)["code"]==2
    if state in cs.HARD:
        assert d.m["colors"]["tray"]=="RED" and advice.guidance(d.m).target=="shield"


def test_consent_record_and_malformed_input(tmp_path):
    key="1"*64
    assert bridge.read_consent(tmp_path) is None
    bridge.consent(tmp_path,key,100)
    raw=(tmp_path/bridge.RECEIPT).read_bytes()
    assert key.encode() not in raw and bridge.read_consent(tmp_path)["retry"]==100
    bridge.consent(tmp_path,None)
    assert bridge.read_consent(tmp_path) is None
    (tmp_path/bridge.RECEIPT).write_bytes(b"broken")
    assert bridge.read_consent(tmp_path)=={"broken":True}
    with pytest.raises(ValueError):bridge.consent(tmp_path,None)


@pytest.mark.parametrize("text",[
    "", "1|OPEN|1|0|0||0|0","1|OPEN|0|0|0||2000|0","1|OPEN|1|2|0||2000|0",
    "1|OPEN|1|1|0||2000|1","1|OPEN|1|0|0|relative|2000|0","1|OPEN|1|0|0||2001|0",
    "1|OPEN|1|0|0||2000|0|more","1|CLOSED|1|0|0||2000|0","1|ALLOW|1|0|0||0|0",
    "1|CLOSED|1|0|0||0|1", "2|OPEN|3|1|1||2000|0","1|OPEN|257|0|1||2000|0"])
def test_invalid_or_inconsistent_ipc(text):
    with pytest.raises(ValueError):bridge.decode(text,1000,2000,1100)


def test_real_wire_format_no_ip_and_relative_lease():
    def send(data):
        fields=data.decode().split("|")
        assert len(fields)==7 and fields[4]=="11644473610000"
        assert 0<int(fields[6])-int(fields[5])<=4000
        return "1|OPEN|2|1|1|"+"a"*64+"|"+fields[6]+"|0"
    answer=bridge.pulse("0"*64,12345,70,10,time.monotonic()+90,send=send)
    assert answer["state"]=="OPEN" and 0<answer["left"]<=4


@pytest.mark.parametrize("provider,ip,seen,want",[
    ("SHIELD4","192.0.2.11","192.0.2.11","OK"),("SHIELD4","192.0.2.11","192.0.2.12","EXIT_CHANGED"),
    ("SHIELD6","2001:db8::1","2001:db8::2","EXIT_CHANGED"),("SHIELD6","2001:db8::1","2001:db8::1","OK")])
def test_exit_check_only_returns_match(provider,ip,seen,want):
    assert sources.decode(provider,'{"ip":"'+seen+'"}',ip)==dict(kind=want)
    for body in ('null','{"ip":"invalid"}','{"ip":4}','{"ip":"::1%3"}','{"ip":"::1","ip":"::1"}','{"ip":"::1","key":"x"}'):
        with pytest.raises((ValueError,TypeError)):sources.decode(provider,body,ip)


def test_do_not_send_without_exact_image_or_accept_after_proxy_restart(monkeypatch):
    pin=dict(port=3128,route=b"proof",protocol="http",ip="192.0.2.10")
    calls=[]
    def send(*args):
        calls.append(args[0]["source"])
        return dict(kind="OK")
    monkeypatch.setattr(sources,"run",send)
    found=dict(pid=11,start=10.0,image=dict(sha="fake"))
    records=iter([[],[found],[found],[dict(found,pid=12)]])
    monkeypatch.setattr(discovery,"listeners",lambda port: next(records))
    assert cs.probe(pin,11,10.,lambda *_:b"proof",threading.Event())["kind"]=="PROXY"
    assert cs.probe(pin,11,10.,lambda *_:b"other",threading.Event())["kind"]=="PROXY"
    assert calls==[]
    assert cs.probe(pin,11,10.,lambda *_:b"proof",threading.Event())["kind"]=="PROXY"
    assert calls==["SHIELD4"]


@pytest.mark.parametrize("index", [0, 1])
def test_lease_does_not_outlive_earliest_geo_result(desk, index):
    d=desk
    deadline=time.monotonic()+2
    d.m["series"][index]["expires"]=deadline
    value=d.switch()
    assert value["open"] and value["expires"] <= deadline and d.b.messages[-1][-1] == deadline
    cs.present(d.m,value)
    d.m["series"][index]["expires"]=time.monotonic()-1
    # The UI retracts the green state even if the worker has made no more progress.
    stale=window.stale_model(d.m)
    assert stale["colors"]["guard"]=="GRAY" and not stale["enhanced"]["shield"]["open"]
    assert d.cycle(3)["state"]=="LINE" and not d.b.messages[-1][-1]
    assert gate.verdict(stale,"claude",True)["code"]==2
