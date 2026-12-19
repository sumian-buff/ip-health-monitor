from conftest import *


def test_24h(h):
    start = h.at
    for n in range(72):
        b = secrets.token_bytes(16)
        for source in ("CLOUDFLARE", "IPINFO_PUBLIC"):
            assert limits.reserve(h.db, h.req(source, b), h.at, h.cfg)
            assert not limits.reserve(h.db, h.req(source, b), h.at + 299999, h.cfg)
        h.step(300)
    assert h.db.execute("select count(*) from request_budget").fetchone()[0] == 144
    req = h.req("IPINFO_LITE", secrets.token_bytes(16))
    assert not limits.reserve(h.db, req, start + ledger.DAY_MS - 1, h.cfg, trial=True)
    assert limits.reserve(h.db, req, start + ledger.DAY_MS, h.cfg)


def test_clock_jump(h):
    limits.clock_hold(h.db, h.at)
    assert all(s["blocked"] for s in limits.overview(h.db, h.at, h.cfg).values())
    assert not limits.reserve(h.db, h.req("CLOUDFLARE", secrets.token_bytes(16)), h.at, h.cfg)
    h.sample("CLOUDFLARE", "US", trial=True)
    assert not limits.check(h.db, "CF", h.at, h.cfg)["blocked"]
    assert limits.check(h.db, "IPINFO", h.at, h.cfg)["blocked"]


def test_retry_limit_after_restart(h):
    wait = h.at + 3600000
    h.sample("IPINFO_PUBLIC", dict(kind="HTTP_429", server=wait))
    h.db.close()
    h.db = ledger.connect(h.l.db, h.l.ddl)
    repo.prepare(h.db, h.l, h.at + 1000)
    for t in (h.at + 299999, h.at + 300000, wait - 1):
        s = limits.check(h.db, "IPINFO", t, h.cfg, manual=True)
        assert s["state"] == "SERVER_HOLD" and not s["allowed"]
    h.step(3601)
    h.sample("IPINFO_PUBLIC", "US")
    assert limits.state(h.db, "IPINFO")["state"] == "RUN"


@pytest.mark.parametrize(
    "v", ["TLS_INVALID", "HTTP_401", "HTTP_403", "UNEXPECTED_REDIRECT", "CHALLENGE"]
)
def test_security(h, v):
    h.sample("CLOUDFLARE", v)
    h.step()
    assert limits.state(h.db, "CF")["state"] == "SECURITY_HOLD"
    assert not limits.check(h.db, "CF", h.at, h.cfg)["allowed"]
    h.sample("CLOUDFLARE", "TIMEOUT", trial=True)
    assert limits.state(h.db, "CF")["state"] == "SECURITY_HOLD"
    h.step()
    h.sample("CLOUDFLARE", "US", trial=True)
    assert limits.state(h.db, "CF")["state"] == "RUN"


def test_explicit_tls_recovery(h):
    assert h.pair("US", "TLS_INVALID").tray == "RED"
    h.step()
    assert h.pair("US", "US", True).tray == "RED"
    h.step()
    assert h.pair("US", "US").tray == "GREEN"


def test_late_server_hold(h):
    h.cancel.set()
    assert h.sample("IPINFO_PUBLIC", dict(kind="HTTP_429", server=h.at + 600000)) is None
    s = limits.check(h.db, "IPINFO", h.at + 300000, h.cfg, manual=True)
    assert s["failures"] == 0 and not s["allowed"]
    assert not repo.histories(h.db)["observations"]


def test_cooldown_shared(h):
    h.sample("IPINFO_PUBLIC", "TIMEOUT")
    h.step()
    h.sample("IPINFO_PUBLIC", "TIMEOUT")
    h.step()
    assert limits.check(h.db, "IPINFO", h.at, h.cfg)["state"] == "PAUSED"
    req = h.req("IPINFO_LITE", secrets.token_bytes(16))
    assert not limits.reserve(h.db, req, h.at, h.cfg)
    h.bind(ALT)
    assert limits.state(h.db, "IPINFO")["state"] == "PAUSED"


def test_long_retry_after(h):
    wait = h.at + 9 * ledger.DAY_MS
    h.sample("IPINFO_PUBLIC", dict(kind="HTTP_429", server=wait))
    assert limits.state(h.db, "IPINFO")["state"] == "CLOCK_HOLD"
    assert not limits.check(h.db, "IPINFO", wait - 1, h.cfg, True)["allowed"]
    assert not limits.check(h.db, "IPINFO", wait + 10, h.cfg, False)["allowed"]
    assert limits.check(h.db, "IPINFO", wait + 10, h.cfg, True)["allowed"]


def test_72h_fast_schedule(h):
    for index in range(96):
        assert h.pair("US", "US").tray == "GREEN"
        cap = limits.overview(h.db, h.at, h.cfg)
        assert cap["CF"]["count"] == cap["IPINFO"]["count"] == min(32, index + 1)
        h.step(45 * 60)
        if (index + 1) % 32 == 0:
            repo.clean(h.db, h.at)
    assert h.db.execute("select count(*) from observation").fetchone()[0] == 192
    assert h.db.execute("select count(*) from request_budget").fetchone()[0] == 64
    assert not incidents.active(h.db)
    repo.verify(h.db)
