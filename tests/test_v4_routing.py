"""Regression tests for the RC2 destination-port, process and egress comparisons."""
import pytest
import audit
from test_v4_core import runner,check,confirm,drain


def sample(engine,rules):
    xr=engine=="xray"
    return {"outbounds":[dict(tag=t,**({"protocol":p} if xr else {"type":s})) for t,p,s in
            [("p","vless","vless"),("q","trojan","trojan"),("d","freedom","direct"),("b","blackhole","block")]],
            "routing" if xr else "route":{"rules":rules}}


@pytest.mark.parametrize("engine,field,expected",[
    ("xray",{"port":443},"DIRECT"),
    ("xray",{"port":"443"},"DIRECT"),
    ("xray",{"port":"1,80,440-443,843"},"DIRECT"),
    ("xray",{"port":"444-555"},"PROXY"),
    ("xray",{"network":"tcp","port":443},"DIRECT"),
    ("xray",{"network":"tcp,udp","port":"443-445"},"DIRECT"),
    ("xray",{"port":"442-440"},"UNKNOWN"),
    ("xray",{"port":True},"UNKNOWN"),
    ("xray",{"port":"443,65536"},"UNKNOWN"),
    ("xray",{"network":"udp"},"PROXY"),
    ("xray",{"port":"443","process":["codex"]},"DIRECT"),
    ("xray",{"process":["other"]},"PROXY"),
    ("xray",{"process":["/path/codex"]},"UNKNOWN"),
    ("sing-box",{"port":443},"DIRECT"),
    ("sing-box",{"port":[80,443]},"DIRECT"),
    ("sing-box",{"port":[80],"port_range":["443:445"]},"DIRECT"),
    ("sing-box",{"port_range":[":443"]},"DIRECT"),
    ("sing-box",{"port_range":["444:"]},"PROXY"),
    ("sing-box",{"port_range":["443-445"]},"UNKNOWN"),
    ("sing-box",{"port_range":["443:442"]},"UNKNOWN"),
    ("sing-box",{"network":["tcp","udp"],"port":443},"DIRECT"),
    ("sing-box",{"port":[1234],"network":"tcp"},"PROXY"),
    ("sing-box",{"process_name":["codex.exe"],"port":443},"DIRECT"),
    ("sing-box",{"process_name":["other.exe"],"port":443},"PROXY"),
    ("sing-box",{"rule_set":["local"],"port":443},"UNKNOWN")])
def test_V16_V17_https_destination(engine,field,expected):
    f=({"domain":["full:api.openai.com"],"outboundTag":"d"} if engine=="xray" else
       {"domain":["api.openai.com"],"outbound":"d"})
    value=audit.classify(sample(engine,[dict(f,**field)]),engine)
    assert value["items"]["CODEX_CLI"]["code"]==expected
    if expected!="UNKNOWN":
        assert value["items"]["CLAUDE_CODE"]["code"]=="PROXY"


@pytest.mark.parametrize("engine",["xray","sing-box"])
@pytest.mark.parametrize("host",["api.ipquery.io","api6.ipify.org","www.cloudflare.com","ipinfo.io","api.ipinfo.io"])
def test_V09_V16_cross_proxy_block(engine,host):
    f=({"domain":["full:"+host],"outboundTag":"q","port":"443"} if engine=="xray" else
       {"domain":[host],"outbound":"q","port":[443]})
    blocked=audit.classify(sample(engine,[f]),engine,lite=host=="api.ipinfo.io")["blocked"]
    assert host in blocked
    if host in ("api.ipquery.io","api6.ipify.org"):
        assert blocked==[host]
    else:assert "www.cloudflare.com" in blocked


def test_V16_unsupported_predecessor():
    f=dict(domain=["full:api.openai.com"],outboundTag="d",port="443")
    cfg=sample("xray",[f])
    cfg["routing"]["script"]="any"
    assert audit.classify(cfg,"xray")["items"]["CODEX_CLI"]["code"]=="UNKNOWN"
    cfg=sample("xray",[{"domain":["geosite:private"],"outboundTag":"p"},f])
    assert audit.classify(cfg,"xray")["items"]["CODEX_CLI"]["code"]=="UNKNOWN"
    cfg=sample("sing-box",[dict(domain=["invalid.test"],ip_cidr=["192.0.2.0/24"],outbound="d")])
    assert audit.classify(cfg,"sing-box")["items"]["CODEX_CLI"]["code"]=="UNKNOWN"


def test_V15_skip_wrong_optional_exit(tmp_path,monkeypatch):
    cfg=sample("sing-box",[dict(domain=["api.ipquery.io"],outbound="q",port=443)])
    with runner(tmp_path) as (e,h):
        original=h.general
        monkeypatch.setattr(h,"general",lambda *a,**kw:dict(original(*a,**kw),audit=audit.classify(cfg,"sing-box")))
        check(e)
        m=confirm(e,True)
        drain(e)
        assert len(h.requests)==2 and not e.plan() and not e.plan(manual=True,trial="REPUTATION")
        assert e.limit["REPUTATION"]["count"]==0 and m["enhanced"]["rep"]["status"]=="SPLIT"
        assert m["colors"]["route"]=="GREEN"


def test_V03_V09_block_split_preview(tmp_path,monkeypatch):
    cfg=sample("xray",[dict(domain=["full:ipinfo.io"],port=443,outboundTag="q")])
    with runner(tmp_path) as (e,h):
        original=h.general
        monkeypatch.setattr(h,"general",lambda *a,**kw:dict(original(*a,**kw),audit=audit.classify(cfg,"xray")))
        with pytest.raises(ValueError,match="SPLIT"):
            check(e)
        assert h.requests==[]


def test_V03_preview_rule_replaced_before_confirmation(tmp_path,monkeypatch):
    with runner(tmp_path) as (e,h):
        check(e)
        original=h.general
        cfg=sample("xray",[dict(domain=["full:ipinfo.io"],port=443,outboundTag="d")])
        monkeypatch.setattr(h,"general",lambda *a,**kw:dict(original(*a,**kw),audit=audit.classify(cfg,"xray")))
        with pytest.raises(ValueError,match="STALE_APPROVAL"):
            confirm(e)
        assert len(h.requests)==2 and not e.pin
