"""Completely offline host for integration and soak tests."""

from __future__ import annotations
import copy
import secrets
import threading
import time
from pathlib import Path

import contract
import guard
import ledger
import localdata as ld
import repository as repo
import sources


class FakeWatch:
    def __init__(self):
        self.event = threading.Event()

    def close(self):
        pass


class FakeHost:
    names = "offline"
    watch = FakeWatch

    def __init__(self, root, bind=True):
        self.ip = "192.0.2.11"
        self.probe = self.mode = "OK"
        self.requests = []
        self.location = ["US", "US"]
        self.allow = threading.Event()
        self.allow.set()
        self.sent = threading.Event()
        self.epoch_id = 1
        self.path = 1
        self.wait = False
        self.power = 1
        self.start = []
        self.online = True
        self.bad_tls = False
        if bind:
            local = ld.LocalStore(Path(root))
            db = ledger.connect(local.db, local.ddl)
            try:
                pin, cfg, _ = repo.prepare(db, local, ld.now())
                if not pin:
                    from conftest import fixture_config
                    fixture_config(cfg)
                    repo.bind(
                        db,
                        local,
                        cfg,
                        None,
                        self.ip,
                        self.read(),
                        self.inspect({}, local.digest),
                        ld.now(),
                        confirmed=True,
                    )
            finally:
                db.close()

    def read(self):
        cfg = {
            "proxyPort": 10808,
            "tunAlias": "singbox_tun",
            "approvedExitIps": [self.ip],
            "probeIntervalSeconds": 30,
            "probeTimeoutSeconds": 8,
            "requiredProcesses": [],
        }
        return dict(
            report="REPORTED" if self.mode == "OK" else self.mode,
            identity="verified",
            stable=True,
            expires=time.monotonic() + 3,
            probe=time.time_ns() // 100 if self.probe == "OK" else 0,
            seen=self.ip,
            instances=[str(self.epoch_id), "1", "1"],
            cfg=cfg,
        )

    def inspect(self, cfg, digest, **kwargs):
        return dict(
            status="OK" if self.online else "UNKNOWN",
            approved=digest("approval", [self.ip]),
            settings=digest("cfg", guard.settings_key(self.read()["cfg"])),
            route=digest("route"),
            topology=digest("topo", self.path),
            v6="CANDIDATE",
            stamp=time.monotonic(),
            port=10808,
            tun_alias="singbox_tun",
            system_display="127.0.0.1:10808",
            tun=self.online,
            connected=self.online,
            system="OK",
            code="OK",
            listener="OK",
            bypass=[],
        )

    def startup(self, enabled):
        self.start.append(enabled)

    def send(self, req, ip, port, timeout, interval, token, cancel):
        assert ip == self.ip and port == 10808
        src = req["source"]
        self.requests.append((time.monotonic(), src, req["epoch"]))
        self.sent.set()
        start = time.monotonic()
        self.allow.wait(8)
        time.sleep(0.02)
        v = self.location[0 if src == "CLOUDFLARE" else 1]
        extras = dict(http_status=200, delta=1)
        if src == "CLOUDFLARE":
            extras.update(colo="SEA", gateway="off", warp="off")
        else:
            extras.update(asn=64512)
        if len(v) == 2:
            data = dict(kind="OK", country=v, provider=sources.BUCKET[src], **extras)
        elif v == "EXIT_CHANGED":
            data = dict(kind="EXIT_CHANGED", country="US", seen_ip="203.0.113.54", http_status=200)
        elif v == "HTTP_429":
            data = dict(kind=v, http_status=429, server=ld.now() + 360_000)
        else:
            data = dict(kind=v)
        return dict(req, started=start, received=time.monotonic(), captured=ld.now(), elapsed=20, **data)
