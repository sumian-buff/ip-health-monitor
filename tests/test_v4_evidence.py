"""Extra coverage for auxiliary evidence. Never calls a public provider."""
import contextlib
import secrets
from types import SimpleNamespace

import pytest

import enrichment as extra
import ledger, limits, localdata as ld
from test_v4_core import check, confirm, drain, runner


@pytest.mark.parametrize("origin,located,age,want",[
    ("GeoLite2-City","US",0,"ERROR"),("DBIP-Country-Lite","DE",0,"DRIFT"),
    ("DBIP-Country-Lite","US",30*86400,"MATCH"),("GeoLite2-Country","US",30*86400+1,"EXPIRED"),
    ("GeoLite2-Country",None,0,"EMPTY"),("GeoLite2-Country","ZZ",0,"ERROR"),
    ("DBIP-Country-Lite","US",-301,"ERROR")])
def test_V14_uses_location_only(tmp_path,monkeypatch,origin,located,age,want):
    import maxminddb
    path=tmp_path/"synthetic.mmdb"
    path.write_bytes(b"{not a real file}"*600)
    @contextlib.contextmanager
    def reader(s,mode):
        assert s==str(path) and mode==maxminddb.MODE_MEMORY
        yield SimpleNamespace(
            metadata=lambda:SimpleNamespace(database_type=origin,build_epoch=1730000000),
            get=lambda ip:dict(registered_country={"iso_code":"US"},country={"iso_code":located}))
    monkeypatch.setattr(maxminddb,"open_database",reader)
    cfg=ld.read_json(ld.ASSET/"config.json")
    cfg["extras"]["db_mode"]="custom"
    cfg["network"]["country"]="US"
    item=extra.offline(cfg,"192.0.2.7",str(path),now=1730000000+age)
    assert item["status"]==want
    if want=="DRIFT":assert item["country"]=="DE"


def test_V14_invalid_file_does_not_clear_dispute(h,tmp_path):
    file=tmp_path/"broken.mmdb"
    cfg=h.cfg
    cfg["extras"]["db_mode"]="custom"
    key=h.p["key"].hex()
    drift=dict(status="DRIFT",country="RU",origin="DBIP-Country-Lite",date="2026-11-01")
    assert extra.audit_metadata(h.db,h.l,key,drift)
    for size in [0,233,9901]:
        file.write_bytes(b"x"*size)
        out=extra.offline(cfg,"192.0.2.11",file)
        assert out["status"]=="ERROR" and extra.audit_metadata(h.db,h.l,key,out)
    file.unlink()
    assert extra.audit_metadata(h.db,h.l,key,extra.offline(cfg,"192.0.2.11",file))
    assert extra.audit_metadata(h.db,h.l,key,dict(drift,status="MATCH",date="2026-10-01"))
    assert not extra.audit_metadata(h.db,h.l,key,dict(drift,status="MATCH",date="2026-12-01"))


def test_V15_revoke_does_not_reset_rolling_cap(tmp_path):
    with runner(tmp_path) as (e,h):
        check(e)
        confirm(e,True)
        drain(e)
        assert e.reputation["kind"]=="OK"
        e.command("extra",dict(revision=e.pin_version,reputation=False))
        assert not e.reputation and not e.db(extra.read_extra,"reputation")
        assert e.limit["REPUTATION"]["count"]==1
        e.command("extra",dict(revision=e.pin_version,reputation=True))
        assert not e.plan(manual=True,trial="REPUTATION")
        assert len([r for r in h.requests if r[1]=="IPQUERY"])==1
    with runner(tmp_path) as (e,h):
        assert not e.reputation and e.limit["REPUTATION"]["count"]==1 and not h.requests


def test_V15_budget_survives_version_and_ip_switch(h):
    h.cfg["extras"]["reputation"]=True
    req=h.req("IPQUERY",secrets.token_bytes(16))
    assert limits.reserve(h.db,req,h.at,h.cfg)
    before=h.at
    record=extra.reputation_result(h.db,h.p,dict(req,kind="HTTP_429",server=before+ledger.DAY_MS+90000),h.at)
    assert not extra.reputation_info(h.cfg,h.p,record,h.at).get("flagged")
    h.step(31)
    h.bind("203.0.113.44")
    assert extra.reputation_info(h.cfg,h.p,record,h.at)["status"]=="WAIT"
    assert not limits.check(h.db,"REPUTATION",before+ledger.DAY_MS-1,h.cfg,manual=True)["allowed"]
    assert not limits.check(h.db,"REPUTATION",before+ledger.DAY_MS,h.cfg,manual=True)["allowed"]
    assert limits.check(h.db,"REPUTATION",before+ledger.DAY_MS+90001,h.cfg,manual=True)["allowed"]


@pytest.mark.parametrize("flag",extra.FLAGS)
def test_V15_tri_state_and_ttl(h,flag):
    h.cfg["extras"]["reputation"]=True
    basic=dict(revision=h.p["rev"],kind="OK",at=h.at)
    for raw,label in [(True,"有标记"),(False,"未命中"),(None,"未核实")]:
        item=dict(basic,flags={flag:raw})
        out=extra.reputation_info(h.cfg,h.p,item,h.at)
        assert extra.FLAGS[flag]+" "+label in out["text"]
        assert extra.reputation_info(h.cfg,h.p,item,h.at+ledger.DAY_MS)["status"]=="EXPIRED"
        assert extra.reputation_info(h.cfg,h.p,item,h.at-1)["status"]=="EXPIRED"
        assert extra.reputation_info(h.cfg,h.p,dict(item,kind="OTHER_EXIT"),h.at)["status"]=="OTHER_EXIT"


@pytest.mark.parametrize("country,zone,part",[
    ("US","Pacific Standard Time","相符"),("US","Eastern Standard Time","相符"),
    ("US","Tokyo Standard Time","不同"),("DE","W. Europe Standard Time","相符"),
    ("JP","Tokyo Standard Time","相符"),("US","invalid zone","无法")])
def test_V18_region_not_inferred_from_timezone(country,zone,part):
    assert part in extra.zone_hint(country,zone)
