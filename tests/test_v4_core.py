"""V01–16 offline tests. No public connection or live OS changes."""
import copy, contextlib, json, secrets, sqlite3, threading,time,shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pytest
import audit, contract, discovery, enrichment as enrich, guard, incidents, judgement, ledger, limits, localdata as ld, localcheck, monitor, onboarding, repository as repo, sources
from fakes import FakeHost

class General(FakeHost):
    def __init__(self,root):
        super().__init__(root,bind=False)
        self.ip="192.0.2.77"
        self.location=["JP","JP"]
        self.preview_count=0
        self.changed=False
        self.lite=False
    def candidates(self,guarded=False):
        assert not guarded
        return [dict(label="Xray",pid=999,start=1,port=10808,image={"sha":"sample"},protocol="socks5h",url="socks5h://127.0.0.1:10808",system=False,guarded=False)]
    def general(self,url,digest,**kw):
        d=self.inspect({},digest)
        return dict(d,url=url,owner_ok=True,owner="Xray",route=digest("route",self.changed),system="CHANGED",
                    system_display="已关闭",code="NA",tun=True,audit=audit.unknown())
    def send(self,req,ip,port,timeout,interval,token,cancel):
        if req["source"]=="IPQUERY":
            self.requests.append((time.monotonic(),req["source"],req["epoch"]))
            now=time.monotonic()
            return dict(req,kind="OK",started=now-0.01,received=now,flags=dict(is_vpn=False),captured=ld.now(),elapsed=10)
        if ip is None:self.preview_count+=1
        result=super().send(req,self.ip,port,timeout,interval,token,cancel)
        if ip is None:result['seen_ip']=self.ip
        return result

@contextlib.contextmanager
def runner(tmp_path,guarded=False):
    h=FakeHost(tmp_path) if guarded else General(tmp_path)
    e=monitor.Monitor(tmp_path,h)
    with ThreadPoolExecutor(max_workers=1) as e.pool:
        try:
            e.start_store()
            e.stable_at=0
            yield e,h
        finally:e.stop_store()

def check(e):
    e.propose()
    e.begin_preview(dict(consent=True,index=0))
    e.wizard_worker.result(timeout=4)
    e.preview_done()
    return e.proof

def confirm(e,rep=False):
    proof=e.proof
    e.save_proof(dict(stamp=proof["stamp"],country=proof["country"],lamp=True,startup=True,reputation=rep))
    e.stable_at=0
    e.read_local(full=True)
    e.cycle()
    return e.latest

def drain(e):
    for _ in range(5):
        if not e.pending and not e.flight:return
        e.dispatch_at=0
        e.launch()
        if e.flight:
            e.flight[0].result(timeout=3)
            e.finish()

def test_V01_blank_no_consent(tmp_path):
    with runner(tmp_path) as (e,h):
        e.cycle()
        e.propose()
        with pytest.raises(ValueError,match='CONSENT'):e.begin_preview(dict(index=0))
        e.command("wizard_cancel",{})
        assert not h.requests and not e.pin
        assert not e.cfg['network']['proxy_url'] and not e.cfg['network']['country']
        assert not e.cfg['extras']['reputation']
        assert not e.plan()

def test_V02_tun_local_socks_without_system_proxy(tmp_path):
    with runner(tmp_path) as (e,h):
        p=check(e)
        assert p["country"]=="JP"
        assert not e.pin and len(h.requests)==2
        m=confirm(e)
        assert m["local"]["tun"] and m["local"]["system_display"]=="已关闭"
        assert m["colors"]["route"]=="GREEN" and m["colors"]["guard"]=="NA" and m['x']['paired']
        assert e.cfg['profile']=='general' and e.pin['country']=='JP'
        assert not e.plan(True) and len(h.requests)==2
        assert h.start==[True]
        assert e.db(lambda db:db.execute("SELECT count(*) FROM first_proof").fetchone()[0])==1
        assert "美国" not in m["text"][0] and "日本" in m["text"][0]
        assert e.db(lambda db:db.execute("SELECT count(*) FROM observation").fetchone()[0])==0
    with runner(tmp_path) as (e,h):
        e.cycle()
        assert e.pin and not h.requests and e.latest['colors']['route']=='GRAY'

@pytest.mark.parametrize('change',["expiry","country","network","owner","cancel"])
def test_V03_cancel_swap(tmp_path,change):
    with runner(tmp_path) as (e,h):
        p=check(e)
        if change=='expiry':p['deadline']=0
        if change=='owner':h.changed=True
        if change=='network':e.new_epoch()
        if change=='cancel':e.command("wizard_cancel",{})
        with pytest.raises(ValueError):
            e.save_proof(dict(stamp=p['stamp'],country='US' if change=='country' else 'JP'))
        assert not e.pin and len(h.requests)==2
        assert e.limit['CF']['count']==e.limit['IPINFO']['count']==1
        assert not e.storage.config.exists()

@pytest.mark.parametrize("cc",["ZZ","XX","XY","AA","UK","us","中国","RU\n"])
def test_V04_country_table(cc):
    with pytest.raises(ValueError):contract.check_country(cc)
    for code in ("US","JP","DE","RU","CA"):assert contract.check_country(code)==code

def test_V05_target_country_and_clock(h):
    h.cfg['network']['country']='DE'
    assert h.pair("DE","DE").tray=="GREEN"
    h.step()
    assert h.pair("DE","RU").tray=="YELLOW"
    h.step()
    assert h.pair("JP","RU").tray=="RED"
    h.step()
    assert h.pair('DE','DE').tray=='RED'
    h.step()
    assert h.pair('DE','DE').tray=='GREEN'

def test_V06_profile_not_downgraded(tmp_path):
    with runner(tmp_path,True) as (e,h):
        assert e.guard_real
        h.mode="UNKNOWN"
        e.read_local(True)
        assert not e.ready(e.frame())
        h.mode="OK"; e.read_local(True)
        e.g["identity"]="unavailable";e.g["report"]="UNKNOWN"
        assert not e.ready(e.frame())

def test_V07_transient_retry(h):
    h.sample("CLOUDFLARE","TIMEOUT");h.step()
    h.sample("CLOUDFLARE","TIMEOUT")
    row=limits.state(h.db,"CF")
    assert row["retry_n"]==1 and row["retry_at"]==h.at+900000 and row["state"]=="PAUSED"

def test_V09_preview_decode_no_private():
    out=contract.extract_geo("CF","ip=8.8.8.8\nloc=US",None)
    assert out['seen_ip']=="8.8.8.8"
    with pytest.raises(ValueError):contract.extract_geo("CF","ip=127.0.0.1\nloc=US",None)

@pytest.mark.parametrize("exists",["user","managed","both","none"])
def test_V10_claude_missing(tmp_path,monkeypatch,exists):
    url="http://127.0.0.1:3000"
    for k,name in (('MANAGED','managed'),('USERSET','user')):
        p=tmp_path/name
        if exists in (name,'both'):p.write_text(json.dumps(dict(env={"HTTP_PROXY":url,"HTTPS_PROXY":url})))
        monkeypatch.setattr(localcheck,k,p)
    assert localcheck.claude_config(url)[0]==("UNKNOWN" if exists=="none" else "OK")

def test_V12_V13_auto_pair(tmp_path):
    with runner(tmp_path,True) as (e,h):
        e.db(limits.clock_hold,ld.now());e.clock_bad=True;e.update_limits()
        e.command("confirmed_clock",dict(epoch=e.epoch.hex()[:12],confirmed=True))
        drain(e)
        assert e.clock_round and e.limit["PROXY_V6"]["state"]=="CLOCK_HOLD"
        assert not e.plan() and not e.plan(True)
        e.clock_round=(e.clock_round[0],e.clock_round[1]-302)
        e.recover_at=0
        def advance(db):
            db.execute("UPDATE source_limit SET last_attempt_ms=last_attempt_ms-302000 WHERE last_attempt_ms>=302000")
        e.db(advance)
        e.deadlines.clear();e.next_auto={k:0 for k in sources.BUCKETS}
        e.update_limits()
        assert e.plan()
        drain(e)
        assert e.clock_round is None and e.limit["PROXY_V6"]["state"]=="RUN"
        assert e.limit["REPUTATION"]["state"]=="RUN"
        assert len(h.requests)==4

def test_V14_offline():
    cfg=ld.read_json(ld.ASSET/"config.json")
    cfg["network"]["country"]="US"
    v=enrich.offline(cfg,'8.8.8.8',now=1796176000)
    assert v.get('country')=='US'
    assert enrich.offline(cfg,'8.8.8.8',now=2100000000)['status']=='EXPIRED'
    assert enrich.zone_hint("US","Pacific Standard Time").startswith("与目标地区")

def test_V15_ipquery_persistence(tmp_path):
    with runner(tmp_path) as (e,h):
        check(e);confirm(e,True);drain(e)
        assert [r[1] for r in h.requests].count('IPQUERY')==1
        assert e.limit["REPUTATION"]["count"]==1
        assert not e.plan() and not e.plan(True)
        assert e.reputation["flags"]["is_vpn"] is False
    with runner(tmp_path) as (e,h):
        assert e.limit['REPUTATION']['count']==1
        assert e.reputation and e.reputation["kind"]=="OK"

def test_V15_missing_is_unknown():
    j=json.dumps(dict(ip="192.0.2.1",risk={"is_proxy":True,"is_vpn":False,"is_mobile":"false"}))
    f=enrich.decode_reputation(j,"192.0.2.1")['flags']
    assert f["is_proxy"] is True and f["is_vpn"] is False and f['is_mobile'] is None and f['is_tor'] is None
    assert enrich.decode_reputation(j,"192.0.2.2")['kind']=="OTHER_EXIT"

def test_V07_transient_respects_deadline_and_per_source(tmp_path):
    with runner(tmp_path,True) as (e,h):
        def block(db):
            db.execute("UPDATE source_limit SET state='PAUSED',failures=2 WHERE bucket='CF'")
            db.execute("UPDATE source_extra SET retry_n=1,retry_at=? WHERE bucket='CF'",(ld.now()+899000,))
        e.db(block)
        e.update_limits()
        assert not e.plan(manual=True,trial="CF")
        e.deadlines.clear()
        e.db(lambda db:db.execute("UPDATE source_extra SET retry_at=1 WHERE bucket='CF'").rowcount)
        e.update_limits()
        assert e.plan()
        assert e.pending==[('CLOUDFLARE',True)]
        drain(e)
        assert len(h.requests)==1 and e.limit["CF"]["state"]=="RUN"
        assert e.remaining("CF")>=299 and e.remaining("IPINFO")>=299

@pytest.mark.parametrize("reason",["permission","broken","conflict"])
def test_V10_existing_unreadable_not_optional(tmp_path,monkeypatch,reason):
    a=tmp_path/"a.json";b=tmp_path/"b.json"
    url="http://127.0.0.1:10808"
    b.write_text(json.dumps(dict(env=dict(HTTP_PROXY=url,HTTPS_PROXY=url))))
    monkeypatch.setattr(localcheck,'MANAGED',a)
    monkeypatch.setattr(localcheck,'USERSET',b)
    if reason=="permission":
        a.mkdir()
        with pytest.raises(Exception):localcheck.claude_config(url)
    elif reason=="broken":
        a.write_text("{")
        with pytest.raises(Exception):localcheck.claude_config(url)
    else:
        a.write_text(json.dumps(dict(env={"HTTPS_PROXY":"http://127.0.0.1:1234"})))
        assert localcheck.claude_config(url)[0]=="CHANGED"

def test_V17_target_specific_exceptions():
    assert localcheck.hits("WWW.PAYPAL.COM.:443")==["PAYPAL"]
    assert not localcheck.hits("notpaypal.com")
    assert not localcheck.hits("www.paypal.com:8181")
    assert set(localcheck.hits(".paypal.com",True))=={"PAYPAL"}
