import pytest
from conftest import *


@pytest.mark.parametrize(
    "cf,info,color",
    [
        ("US", "US", "GREEN"),
        ("RU", "US", "YELLOW"),
        ("US", "RU", "YELLOW"),
        ("RU", "RU", "RED"),
        ("RU", "SG", "RED"),
        ("RU", "TIMEOUT", "YELLOW"),
        ("US", "TIMEOUT", "GRAY"),
    ],
)
def test_country(h, cf, info, color):
    assert h.pair(cf, info).tray == color
    assert (
        h.db.execute("select tray from decision_snapshot order by snapshot_id desc").fetchone()[0]
        == color
    )


def test_changed(h):
    h.pair("US", "US")
    h.step()
    assert h.pair(dict(kind="EXIT_CHANGED", seen_ip=ALT, country="US"), "US").tray == "RED"
    assert h.db.execute("select count(*) from comparable_geo").fetchone()[0] == 3
    assert h.db.execute("select seen_country from changed_exit").fetchone()[0] == "US"
    assert {r["reason"] for r in incidents.active(h.db)} == {"EXIT_CHANGED"}
    assert ADDR not in repo.export(h.db, h.l) and ALT not in repo.export(h.db, h.l)


def test_recovery(h):
    assert h.pair("RU", "RU").tray == "RED"
    h.step()
    assert h.pair("US", "US").tray == "RED"
    h.step()
    assert h.pair("US", "US").tray == "GREEN"
    assert not incidents.active(h.db)
    assert any(
        r["previous"] == "RU" and r["country"] == "US" for r in repo.histories(h.db)["observations"]
    )
