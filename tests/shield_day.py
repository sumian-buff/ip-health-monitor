"""Virtual 24-hour 4.1 controller exercise, not a real-time soak or firewall test."""
import argparse
from collections import Counter
from concurrent.futures import Future
import json
from pathlib import Path
import threading
from types import SimpleNamespace

from frozen_source import activate


class Inline:
    def __init__(self):
        self.failures = []

    def submit(self, fn, *args):
        result = Future()
        try:
            result.set_result(fn(*args))
        except Exception as error:
            if not isinstance(error, OSError) or str(error) != "synthetic service outage":
                self.failures.append(error)
            result.set_exception(error)
        return result

    def shutdown(self, **kw):
        pass


class Host:
    key = "6" * 64
    active = broken = False
    now = until = 0
    total = 0
    state = ""
    recovery = None
    pending = None

    def identifier(self, *args):
        return self.key

    def read_consent(self, _):
        return dict(binding=self.key, retry=0)

    def registration(self):
        return "PRESENT"

    def pulse(self, key, port, pid, started, expiry):
        assert (key, port, pid, started) == (self.key, 3128, 222, 1)
        if self.broken:
            raise OSError("synthetic service outage")
        self.total += 1
        if expiry:
            # The next call after evidence of a changed address must revoke.
            assert not self.state and self.evidence.live(self.now)
            if self.recovery is not None:
                assert self.evidence.reason == "OPEN" and not self.evidence.recover
        self.until = min(self.now + 4, expiry) if expiry else 0
        return dict(state="OPEN" if self.until else "CLOSED", count=2, desktop=1, cli=["a"*64],
                    active=self.active, left=max(0, self.until - self.now))

    def probe(self, pin, pid, stamp, digest, stop):
        assert not stop.is_set() and not self.state and self.active
        response = self.pending or "OK"
        self.pending = None
        self.stats[response] += 1
        # A pending sample is accepted by the controller on the following tick.
        return dict(kind=response, http_status=200 if response in ("OK", "EXIT_CHANGED") else 0,
                    captured=int(self.now * 1000))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, required=True)
    args = parser.parse_args()
    assert __debug__
    mark, finder = activate(args.build.resolve(strict=True))
    import claude_shield as cs
    assert "claude_shield" in finder.loaded
    host = Host()
    host.stats = Counter()
    engine = SimpleNamespace(pin=dict(ip="192.0.2.3", protocol="http", port=3128, route=b"r"),
        epoch=0, guard_real=False, root=None, storage=SimpleNamespace(digest=None),
        closing=threading.Event(), wake=threading.Event(), emit=lambda *a, **k: None)
    model = dict(pin=True, reason="OK", colors={"route": "GREEN"}, recovery=False,
                 x=dict(paired=True, epoch="CURRENT", proxy="OK", pin="OK"))
    net = dict(listener_start=1, listener_pid=222, owner_ok=True, route=b"r")
    cs.time = SimpleNamespace(monotonic=lambda: host.now)
    controller = cs.Controller(engine, backend=host, checker=host.probe, pool=Inline())
    host.evidence = controller.evidence
    outcomes = Counter()
    first = None
    completed = 0
    for tick in range(115200):
        host.now = 100 + tick * .75
        slot = tick % 9600
        host.active = slot >= 4800
        host.broken = 6500 <= slot < 6540
        invalid = 7000 <= slot < 7070
        host.state = "network" if invalid else ""
        if slot in (7000, 7070):
            engine.epoch += 1
        if slot == 5350:
            host.pending = "TIMEOUT"
        if slot == 5900:
            host.pending = "EXIT_CHANGED"
        if tick % 3600 == 0:
            model["series"] = [dict(expires=host.now+3600), dict(expires=host.now+3599)]
        last = controller.last
        result = controller.tick(model, net, invalid=invalid)
        if controller.pool.failures:
            raise controller.pool.failures[0]
        state = result["state"]
        outcomes[state] += 1
        if state == "CHANGED" and last["state"] != state:
            host.recovery = host.now
            first = None
        if state == "RECOVERY" and first is None:
            first = host.now
            assert host.recovery is not None and first >= host.recovery + 15
        if host.recovery is not None and controller.evidence.reason == "OPEN":
            assert first and host.now >= first + 10
            host.recovery = None
            completed += 1
        if result["open"]:
            assert result["expires"] > host.now and host.until > host.now and not invalid
            assert state in ("OPEN", "RETRY") and host.recovery is None
        if 2 <= slot < 4800:
            assert state == "IDLE" and host.until <= host.now
        if 6507 <= slot < 6540:
            assert host.until <= host.now and state == "SERVICE"
        if 7001 <= slot < 7070:
            assert not host.until and not result["open"]
        if 4806 <= slot < 5900 or 6550 <= slot < 7000 or 7080 <= slot < 9600:
            assert result["open"], (slot, result["state"])
    assert completed == 12 and host.stats["TIMEOUT"] == host.stats["EXIT_CHANGED"] == 12
    assert 1400 < host.stats["OK"] < 2000 and outcomes["RETRY"] and not outcomes["INVALID"]
    controller.close()
    print(json.dumps(dict(virtual_hours=24, real_time=False, simulated_service=True, version=mark["version"],
          steps=sum(outcomes.values()), probes=host.stats, states=outcomes, recovered_changes=completed,
          real_requests=0, faults_per_type=12)))


if __name__ == "__main__":
    main()
