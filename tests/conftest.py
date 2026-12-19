import copy
import secrets
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
import contract, guard, incidents, judgement, ledger, limits, localdata as ld, repository as repo, sources

def fixture_config(cfg):
    if cfg["profile"]=="setup":
        cfg["profile"]="guarded"
        cfg["network"].update(country="US",proxy_url="http://127.0.0.1:10808",tun_alias="singbox_tun",pin_source="guard_confirmed")
        cfg["reviews"].update(spur_days=7,google_days=7)
        cfg["extras"]["protection"]=True
    return cfg

ADDR = "192.0.2.11"
ALT = "198.51.100.25"


def simulated(local, ip=ADDR):
    cfg = {
        "proxyPort": 10808,
        "tunAlias": "singbox_tun",
        "approvedExitIps": [ip],
        "probeIntervalSeconds": 30,
        "probeTimeoutSeconds": 8,
        "requiredProcesses": [],
    }
    g = dict(
        report="REPORTED",
        identity="verified",
        stable=True,
        expires=time.monotonic() + 3,
        probe=time.time_ns() // 100,
        seen=ip,
        instances=["1", "1", "1"],
        cfg=cfg,
    )
    net = dict(
        status="OK",
        approved=local.digest("approval", [ip]),
        settings=local.digest("cfg", guard.settings_key(cfg)),
        route=local.digest("route"),
        topology=local.digest("topo"),
        v6="CANDIDATE",
        stamp=time.monotonic(),
        port=10808,
        tun_alias="singbox_tun",
        tun=True,
        system="OK",
        code="OK",
        listener="OK",
        bypass=[],
    )
    return g, net


class Harness:
    def __init__(self, root):
        self.l = ld.LocalStore(root)
        self.at = ld.now()
        self.db = ledger.connect(self.l.db, self.l.ddl)
        self.p, self.cfg, _ = repo.prepare(self.db, self.l, self.at)
        fixture_config(self.cfg)
        self.bind(ADDR)
        self.epoch = secrets.token_bytes(16)
        self.samples = {}
        self.good = None
        self.cancel = threading.Event()
        self.t = time.monotonic()

    def bind(self, ip):
        g, n = simulated(self.l, ip)
        self.p, self.cfg = repo.bind(
            self.db, self.l, self.cfg, self.p, ip, g, n, self.at, confirmed=True
        )

    def frame(self):
        return dict(
            cfg=self.cfg,
            valid=True,
            mono=self.t,
            at=self.at,
            samples=self.samples,
            epoch=self.epoch,
            pin_state="OK",
            proxy="OK",
            reason="OK",
            bypass=[],
            guard="REPORTED",
            v6="CANDIDATE",
            due=[],
            revision=self.p["rev"],
        )

    def step(self, sec=302):
        self.at += sec * 1000
        self.t += sec

    def req(self, source, batch, trial=False):
        return dict(
            epoch=self.epoch,
            revision=self.p["rev"],
            route_key=self.p["route"],
            ip_key=self.p["key"],
            source=source,
            target=sources.URL[source],
            request_id=secrets.token_bytes(16),
            batch=batch,
            trial=trial,
        )

    def sample(self, source, v, batch=None, trial=False):
        req = self.req(source, batch or secrets.token_bytes(16), trial)
        assert limits.reserve(self.db, req, self.at, self.cfg, trial=trial)
        if type(v) is str:
            if len(v) == 2:
                v = dict(kind="OK", country=v)
            else:
                v = dict(kind=v)
        s = dict(
            req,
            **v,
            started=self.t - 0.2,
            received=self.t,
            captured=self.at,
            expires=self.t + 3600,
            outcome=v["kind"],
            elapsed=200,
        )
        if s["kind"] in ("EXIT_CHANGED", "OK"):
            s["http_status"] = 200
        if s["kind"] == "OK":
            s["provider"] = sources.BUCKET[source]
            s.setdefault("delta", 1)
            if source == "CLOUDFLARE":
                s.update(warp="off", gateway="off", colo="SEA")
        self.samples[source] = s
        r = judgement.accept(self.db, self.l, self.p, self.frame(), s, self.good, self.cancel)
        if r:
            self.good = r[1]
        return r

    def pair(self, cf, ip, trial=False):
        b = secrets.token_bytes(16)
        self.sample("CLOUDFLARE", cf, b, trial)
        self.sample("IPINFO_PUBLIC", ip, b, trial)
        return judgement.view(self.frame(), incidents.active(self.db))[1]


@pytest.fixture
def h(tmp_path):
    x = Harness(tmp_path)
    yield x
    x.db.close()
