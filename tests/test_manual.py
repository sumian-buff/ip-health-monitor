from conftest import *


def test_muse(h):
    def log(binding):
        return incidents.manual(h.db, h.l, h.p, h.cfg, "MUSE", binding, "UNEXPECTED", "RU", h.at)

    issue = log("UNKNOWN")
    assert log("UNKNOWN") == issue
    other = log("SAME")
    assert other != issue
    assert log("OTHER") == None
    assert len(incidents.active(h.db)) == 2
    incidents.acknowledge(h.db, issue, h.at)
    d = h.pair("US", "US")
    assert (d.site, d.tray, d.route) == ("YELLOW", "YELLOW", "GREEN")
    incidents.resolve(h.db, issue, "FALSE_POSITIVE", h.at)
    assert len(incidents.active(h.db)) == 1
    incidents.resolve(h.db, other, "RECOVERED", h.at)
    assert not incidents.active(h.db)
    assert log("UNKNOWN") != issue


def test_approval_switch(h):
    def log(binding):
        return incidents.manual(h.db, h.l, h.p, h.cfg, "GOOGLE", binding, "DENIED", "RU", h.at)

    a = log("SAME")
    b = log("UNKNOWN")
    h.bind(ADDR)
    assert {x["id"] for x in incidents.active(h.db)} == {a, b}
    h.bind(ALT)
    assert [x["id"] for x in incidents.active(h.db)] == [b]
    assert (
        h.db.execute("select resolution from incident where incident_id=?", (a,)).fetchone()[0]
        == "SUPERSEDED"
    )
    incidents.resolve(h.db, b, "OTHER_ROUTE", h.at)
    assert not incidents.active(h.db)


def test_manual_cannot_close_automatic(h):
    h.pair("RU", "RU")
    for r in incidents.active(h.db):
        with pytest.raises(ValueError):
            incidents.resolve(h.db, r["id"], "FALSE_POSITIVE", h.at)
    assert judgement.view(h.frame(), incidents.active(h.db))[1].tray == "RED"


def test_due(h):
    def due():
        return incidents.reminders(h.db, h.l, h.p, h.cfg, h.at)

    assert due() == ({}, [])
    h.step(7 * 86400)
    assert set(due()[1]) == {"GOOGLE", "SPUR"}
    assert due()[1] == []
    incidents.manual(h.db, h.l, h.p, h.cfg, "SPUR", "UNKNOWN", "NOT_ANONYMOUS", None, h.at)
    assert "SPUR" in due()[0]
    incidents.manual(h.db, h.l, h.p, h.cfg, "SPUR", "SAME", "NOT_ANONYMOUS", None, h.at)
    assert set(due()[0]) == {"GOOGLE"}
    h.step(7 * 86400)
    assert due()[1] == ["SPUR"]
