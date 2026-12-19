"""Transport availability is different from evidence of a changed egress."""
import secrets
import pytest
import contract, incidents, ledger, limits, repository as repo
from conftest import ADDR, ALT


def changed(country="US"):
    return dict(kind="EXIT_CHANGED", seen_ip=ALT, country=country)


@pytest.mark.parametrize("which", ["CF", "IPINFO", "both"])
@pytest.mark.parametrize("country", ["US", "RU", None])
def test_V05_V12_repeated_changed_exit_requires_two_real_pairs(h, which, country):
    original = h.p["key"]
    for _ in range(3):
        assert h.pair(changed(country) if which!="IPINFO" else "US",
                      changed(country) if which!="CF" else "US").tray == "RED"
        assert {r["reason"] for r in incidents.active(h.db)} == {"EXIT_CHANGED"}
        assert repo.current(h.db)["ip_key"] == original
        assert h.good is None
        for b in ("CF","IPINFO"):
            lim=limits.state(h.db,b)
            assert (lim["state"],lim["failures"],lim["retry_n"]) == ("RUN",0,0)
            assert not limits.check(h.db,b,h.at+299999,h.cfg)["allowed"]
        h.step()
    assert h.pair("US","US").tray == "RED" and h.good is not None
    h.step()
    assert h.pair("US","US").tray == "GREEN" and not incidents.active(h.db)
    assert repo.current(h.db)["ip_key"] == original and h.p["ip"]==ADDR
    assert h.db.execute("select count(*) from request_budget").fetchone()[0]==10
    assert h.db.execute("select count(*) from observation where outcome='CHANGED'").fetchone()[0]==(6 if which=="both" else 3)
    assert h.db.execute("select count(*) from observation where outcome='OK' and ip_key!=?",(original,)).fetchone()[0]==0


def test_V12_same_country_exit_change_breaks_first_good_pair(h):
    assert h.pair(changed(),"US").tray=="RED"
    h.step()
    assert h.pair("US","US").tray=="RED" and h.good
    h.step()
    assert h.pair("US",changed()).tray=="RED" and not h.good
    h.step()
    assert h.pair("US","US").tray=="RED"
    h.step()
    assert h.pair("US","US").tray=="GREEN"


@pytest.mark.parametrize("old,failures", [("PAUSED",2),("SECURITY_HOLD",0),("CLOCK_HOLD",1)])
def test_V07_exit_does_not_release_existing_protected_holds(old,failures):
    for manual in (True,False):
        assert contract.advance_limit(old,failures,"EXIT_CHANGED",manual=manual,ready=True)[0]==old


@pytest.mark.parametrize("old,n", [("RUN",0),("RUN",1),("SERVER_HOLD",1)])
def test_V07_transport_return_is_good_for_source_only(old,n):
    assert contract.advance_limit(old,n,"EXIT_CHANGED",ready=True)==("RUN",0)
    assert contract.advance_limit(old,n,"EXIT_CHANGED",ready=False)==(old,n)


def test_V07_repeated_change_after_timeout_is_not_another_timeout(h):
    h.sample("CLOUDFLARE","TIMEOUT")
    h.step()
    h.sample("CLOUDFLARE",changed())
    one=limits.state(h.db,'CF')
    assert one['state']=='RUN' and one['failures']==0 and one['reason']=='EXIT_CHANGED'
    h.step()
    h.sample("CLOUDFLARE","TIMEOUT")
    assert limits.state(h.db,'CF')['failures']==1


@pytest.mark.parametrize("why",["TIMEOUT","CONNECT","DNS","REFUSED","PROXY_REFUSED"])
def test_V07_known_temporary_retry_returned_different_ip(h,why):
    h.sample("CLOUDFLARE",why)
    h.step()
    h.sample("CLOUDFLARE",why)
    assert limits.state(h.db,"CF")["state"]=="PAUSED"
    assert not limits.check(h.db,"CF",h.at+899999,h.cfg,True)["allowed"]
    h.step(905)
    h.sample("CLOUDFLARE",changed(),trial=True)
    row=limits.state(h.db,"CF")
    assert (row['state'],row['failures'],row['retry_n'],row['retry_at'])==("RUN",0,0,0)
    assert {r["reason"] for r in incidents.active(h.db)}=={"EXIT_CHANGED"}
    assert h.good is None and h.p["ip"]==ADDR


@pytest.mark.parametrize("reason",["FORMAT","HTTP_429","UNKNOWN","EXIT_CHANGED","HTTP_403","TLS_INVALID"])
def test_V07_changed_address_not_a_release_for_other_pauses(h,reason):
    old="SECURITY_HOLD" if reason in contract.SECURITY_STOP else "PAUSED"
    h.db.execute("update source_limit set state=?, failures=2 where bucket='CF'",(old,))
    h.db.execute("update bucket_detail set reason=? where bucket='CF'",(reason,))
    h.sample("CLOUDFLARE",changed(),trial=True)
    row=limits.state(h.db,"CF")
    assert row["state"]==old and row["retry_n"]==0 and h.good is None


def test_V07_stale_changed_response_only_extends_server_deadline(h):
    until=h.at+3720000
    with ledger.write_tx(h.db):
        limits.apply(h.db,dict(source="CLOUDFLARE",kind="EXIT_CHANGED",server=until),h.at,stale=True)
    s=limits.state(h.db,"CF")
    assert s["server"]==until and s["failures"]==0 and s["reason"]=="NONE"
    assert not limits.check(h.db,"CF",until-1,h.cfg,True)["allowed"]


def test_V07_ipinfo_lite_uses_same_budget_after_repeated_change(h):
    h.cfg["sources"]["ipinfo_plan"]="lite"
    for _ in range(2):
        h.sample("IPINFO_LITE",changed())
        row=limits.check(h.db,'IPINFO',h.at,h.cfg)
        assert row['state']=="RUN" and not row['allowed']
        assert not limits.reserve(h.db,h.req('IPINFO_PUBLIC',secrets.token_bytes(16)),h.at,h.cfg)
        h.step()
    assert limits.check(h.db,'IPINFO',h.at,h.cfg)['count']==2
