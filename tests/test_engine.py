import queue
import time
import traceback

from engine import Engine
from fakes import FakeHost
from conftest import *


def until(fn, t=3):
    end = time.monotonic() + t
    while not fn():
        if time.monotonic() >= end:
            raise AssertionError("timeout")
        time.sleep(0.025)


def done(e):
    e.post("stop")
    e.join(3)
    assert not e.is_alive()
    for i in list(e.events.queue):
        if i[0] == "test_error":
            raise i[1]["exc"]
    assert e.errors == 0


def test_late(tmp_path):
    host = FakeHost(tmp_path)
    host.allow.clear()
    e = Engine(tmp_path, host)
    e.start()
    try:
        until(lambda: e.latest)
        e.stable_at = 0
        until(host.sent.is_set)
        epoch = e.epoch
        host.path = 2
        e.post("resume")
        until(lambda: e.epoch != epoch)
        host.allow.set()
        until(lambda: not e.flight)
        assert len(host.requests) == 1 and not e.samples and not e.records["observations"]
        assert e.latest["colors"]["tray"] == "GRAY"
        assert e.limit["CF"]["count"] == 1
    finally:
        done(e)


def test_bound(tmp_path):
    host = FakeHost(tmp_path)
    e = Engine(tmp_path, host)
    e.start()
    try:
        until(lambda: e.latest)
        e.stable_at = 0
        until(lambda: e.latest.get("colors", {}).get("tray") == "GREEN", 4)
        assert len(host.requests) == 2
        assert host.requests[1][0] - host.requests[0][0] >= 0.15
        for _ in range(5):
            e.post("refresh")
        time.sleep(0.4)
        assert len(host.requests) == 2
        e.post("resume")
        until(lambda: e.latest["colors"]["tray"] == "GRAY")
        assert e.samples == {}
    finally:
        done(e)
    second = Engine(tmp_path, host)
    second.start()
    try:
        until(lambda: second.latest)
        second.stable_at = 0
        time.sleep(0.5)
        assert len(host.requests) == 2 and second.latest["colors"]["tray"] == "GRAY"
    finally:
        done(second)


def test_no_binding(tmp_path):
    host = FakeHost(tmp_path, bind=False)
    e = Engine(tmp_path, host)
    e.start()
    try:
        until(lambda: e.latest)
        e.stable_at = 0
        e.post("refresh")
        time.sleep(0.4)
        assert not host.requests
    finally:
        done(e)


def test_guard_exit_reset(tmp_path):
    host = FakeHost(tmp_path)
    real = host.read

    def reporting():
        g = real()
        if host.wait:
            g["seen"] = "198.51.100.23"
            g["report"] = "CLOSED"
        return g

    host.read = reporting
    e = Engine(tmp_path, host)
    e.start()
    try:
        until(lambda: e.latest)
        e.stable_at = 0
        until(lambda: e.latest.get("colors", {}).get("tray") == "GREEN", 4)
        old = e.epoch
        host.wait = True
        e.post("inspect")
        until(lambda: e.latest["colors"]["tray"] == "RED")
        assert not e.samples and e.cancel.is_set()
        assert "EXIT_CHANGED" in {r["reason"] for r in e.opened}
        host.wait = False
        e.post("inspect")
        until(lambda: e.epoch != old)
        assert not e.samples and not e.cancel.is_set() and not e.first_good
        assert len(host.requests) == 2
    finally:
        done(e)


def test_topology_dup(tmp_path):
    host = FakeHost(tmp_path)
    e = Engine(tmp_path, host)
    e.start()
    try:
        until(lambda: e.latest)
        old = e.epoch
        e.watch.event.set()
        until(lambda: not e.watch.event.is_set())
        assert e.epoch == old and not host.requests
        host.epoch_id += 1
        e.post("inspect")
        until(lambda: e.epoch != old)
        assert not e.samples
    finally:
        done(e)
