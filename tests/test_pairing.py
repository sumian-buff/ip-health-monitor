"""A report can expire between the two serial sends. Never bypass the guard or splice old batches."""
from concurrent.futures import ThreadPoolExecutor
from conftest import *
from fakes import FakeHost
from engine import Engine


@pytest.fixture
def staged(tmp_path):
    host = FakeHost(tmp_path)
    e = Engine(tmp_path, host)
    with ThreadPoolExecutor(max_workers=1) as e.pool:
        try:
            e.start_store()
            e.stable_at = 0
            e.read_local(full=True)
            assert e.plan()
            e.launch()
            e.flight[0].result(timeout=2)
            e.finish()
            assert set(e.samples) == {"CLOUDFLARE"}
            assert [t[0] for t in e.pending] == ["IPINFO_PUBLIC"]
            yield e, host
        finally:
            e.stop_store()


def launch(e):
    e.dispatch_at = 0
    e.launch()


def complete(e):
    e.flight[0].result(timeout=2)
    e.finish()


def test_expiry_between_sources(staged):
    e, host = staged
    first = e.batch
    host.mode = "UNKNOWN"
    for _ in range(4):
        launch(e)
        assert not e.flight and e.pending and e.batch == first
        assert e.limit["IPINFO"]["count"] == 0
        assert not e.ready(e.frame()) and not e.plan(manual=True)
    assert len(host.requests) == 1
    host.mode = "OK"
    launch(e)
    complete(e)
    assert len(host.requests) == 2 and e.batch == first
    assert e.limit["IPINFO"]["count"] == 1 and not e.pending
    x, d, _ = judgement.view(e.frame(), e.opened)
    assert x["paired"] and d.route == "GREEN"
    assert e.next_auto["CF"] == e.next_auto["IPINFO"]


def test_discard_after_wait_limit(staged):
    e, host = staged
    host.mode = "UNKNOWN"
    launch(e)
    first = e.batch
    host.mode = "OK"
    e.batch_deadline = time.monotonic() - 1
    launch(e)
    assert len(host.requests) == 1 and not e.pending
    assert e.plan() and e.batch != first
    launch(e)
    complete(e)
    x, d, _ = judgement.view(e.frame(), e.opened)
    assert not x["paired"] and d.route == "GRAY"
    assert e.next_auto["CF"] == e.next_auto["IPINFO"]


@pytest.mark.parametrize("reason", ["restart", "other_exit", "guard_closed", "route", "offline", "resume"])
def test_invalidation_while_waiting(staged, reason):
    e, host = staged
    host.mode = "UNKNOWN"
    launch(e)
    assert e.pending
    host.mode = "OK"
    if reason == "restart":
        host.epoch_id += 1
    elif reason == "other_exit":
        host.ip = "203.0.113.71"
    elif reason == "guard_closed":
        host.mode = "CLOSED"
    elif reason == "route":
        host.path += 1
    elif reason == "offline":
        host.online = False
    else:
        e.post("resume")
    launch(e)
    assert not e.pending and not e.flight and len(host.requests) == 1
    assert e.limit["IPINFO"]["count"] == 0


def test_same_deadline_for_next_round(staged):
    e, host = staged
    first = e.next_auto["CF"]
    launch(e)
    complete(e)
    assert first <= e.next_auto["CF"] == e.next_auto["IPINFO"]
    assert not e.plan()
    assert not e.plan(manual=True)


def test_gap_does_not_postpone_server_retry(staged):
    e, host = staged
    e.next_auto["CF"] = 0
    launch(e)
    complete(e)
    assert e.next_auto["CF"] == 0 and e.next_auto["IPINFO"] > time.monotonic()


def test_deadline_crossed_mid_plan(staged, monkeypatch):
    e, host = staged
    e.pending.clear()
    for bucket in ("CF", "IPINFO"):
        e.limit[bucket]["next"] = 0
        e.deadlines[bucket] = 0
    remaining = iter((0, 0.001, 0, 0))
    monkeypatch.setattr(e, "remaining", lambda bucket: next(remaining, 0))
    assert not e.plan()
    assert e.plan() and len(e.pending) == 2
