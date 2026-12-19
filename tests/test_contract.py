"""Offline acceptance tests for the specification. No contacts with real endpoints or production files."""

import copy
from pathlib import Path
import sqlite3
import datetime as dt

import pytest
from jsonschema import Draft202012Validator

import contract as c

FILES = Path(__file__).resolve().parent.parent


def load(name):
    return c.strict_json((FILES / name).read_text(encoding="utf-8"))


VECTORS = load("scenarios.json")
SCHEMA = load("config.schema.json")
CONFIG = load("config.json")


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda v: v["id"])
def test_matrix(case):
    result = c.decide(
        VECTORS["base"] | case["patch"], independent_time_simulation=case.get("phase") == 2
    )
    assert {k: getattr(result, k) for k in case["expected"]} == case["expected"]
    assert result.account == "UNVERIFIED" and not result.launcher_enabled
    assert (
        result.route_action
        == {"GRAY": "WAIT", "RED": "STOP", "GREEN": "CHECKED", "YELLOW": "REVIEW"}[result.route]
    )


def test_schema_examples():
    Draft202012Validator.check_schema(SCHEMA)
    assert c.validate_config(CONFIG, SCHEMA)
    o = copy.deepcopy(CONFIG)
    o["sources"].update(
        ipinfo_plan="lite",
        ipinfo_url="https://api.ipinfo.io/lite/me",
        credential_ref="dpapi:ipinfo-lite",
    )
    assert c.validate_config(o, SCHEMA)


def test_extra_sites_no_urls():
    o = copy.deepcopy(CONFIG)
    item = {"id": "local_0123456789abcdef", "label": "Example 站点", "days": 7}
    o["manual_sites"] = [item]
    assert c.validate_config(o, SCHEMA)
    for bad in [
        [item | dict(url="https://example.org")],
        [item | dict(label="https://example.org")],
        [item, item | dict(label="Test2")],
        [item, item | dict(id="local_1123456789abcdef")],
        [item | dict(days=7.0)],
        [item | dict(id="bad")],
    ]:
        with pytest.raises(ValueError):
            c.validate_config(o | {"manual_sites": bad}, SCHEMA)


@pytest.mark.parametrize(
    "group,key,value",
    [
        ("network", "proxy_url", "[http://127.0.0.1:10808](http://127.0.0.1:10808)"),
        ("network", "proxy_url", "http://127.0.0.1:0"),
        ("network", "proxy_url", "http://127.0.0.1:65536"),
        ("network", "proxy_url", "http://127.0.0.1:80\n"),
        ("network", "proxy_url", "http://user:example@127.0.0.1:10808"),
        ("network", "proxy_url", "http://127.0.0.1:10808/suffix"),
        ("network", "proxy_url", "http://192.0.2.1:10808"),
        ("network", "expected_asn", True),
        ("network", "expected_asn", 4294967296),
        ("network", "allow_direct", True),
        ("network", "follow_proxy_changes", True),
        ("network", "country", "ZZ"),
        ("network", "tun_alias", "not-allowed\n"),
        ("guard", "poll_ms", 10000),
        ("sources", "ipinfo_plan", "lite"),
        ("sources", "ipinfo_url", "https://api.ipinfo.io/lite/me"),
        ("sources", "credential_ref", "token"),
        ("sources", "cloudflare", "https://user:example@example.org/"),
        ("sources", "geo_ttl_min", 45),
        ("sources", "manual_min_s", 600),
        ("sources", "geo_interval_min", 1),
        ("sources", "ipinfo_token", "secret-sample"),
        ("sources", "timeout_s", 8.0),
        ("privacy", "export_default", "all"),
        ("privacy", "send_diagnostics", True),
        ("optional", "google_http", True),
        ("optional", "launcher", True),
        ("optional", "split_probe", True),
        ("optional", "youtube_html", True),
        ("optional", "geolite2", True),
        ("reviews", "spur_days", 1),
        ("ipv6", "local_route_audit", False),
    ],
)
def test_invalid_setting(group, key, value):
    o = copy.deepcopy(CONFIG)
    o[group][key] = value
    with pytest.raises(ValueError) as exc:
        c.validate_config(o, SCHEMA)
    assert "example" not in str(exc.value) and "secret-sample" not in str(exc.value)


@pytest.mark.parametrize("port", [1, 8080, 10808, 65530, 65535])
def test_loopback_port(port):
    obj = copy.deepcopy(CONFIG)
    obj["profile"]="general"
    obj["network"].update(country="JP",pin_source="pair_confirmed")
    obj["network"]["proxy_url"] = "http://127.0.0.1:" + str(port)
    assert c.validate_config(obj, SCHEMA)


@pytest.mark.parametrize("text", ['{"k":1,"k":2}', '{"one":{"x":1,"x":2}}', '{"a":NaN}', '{"b":1e600}'])
def test_strict_json(text):
    with pytest.raises(ValueError):
        c.strict_json(text)


NOW = c.ticks("2026-12-16T16:00:00.0000000Z")


def stamp(age):
    whole, part = divmod(NOW - round(age * c.TICKS), c.TICKS)
    return (
        dt.datetime.fromtimestamp(whole, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{part:07d}Z"
    )


def guard_sample():
    state = dict(
        status="healthy",
        diagnosticOnly=False,
        networkPaused=False,
        reasons=[],
        protectionMode="network-pause",
        protectionCoverage="covered",
        toolProtectionCoverage="covered",
        networkGateCoverage=True,
        guardianStartedAtUtc=stamp(200),
        guardProcessId=10,
        checkedAt=stamp(1),
        lastProbe=stamp(22),
        coverageCheckedAt=stamp(26),
        lastProbeIp=c.A,
        proxy="http://127.0.0.1:10808",
        tunAlias="singbox_tun",
    )
    gate = dict(
        updatedAt=stamp(0.1),
        ownerPid=2,
        ownerStartedAtUtc=stamp(205),
        status="healthy",
        reason="healthy",
        persistentVerified=True,
        permitsEnabled=True,
        observedGuardianCheckedAt=stamp(1),
    )
    dog = dict(updatedAt=stamp(0.2), startedAtUtc=stamp(210), pid=15)
    config = dict(
        proxyPort=10808,
        approvedExitIps=[c.A],
        probeIntervalSeconds=30,
        probeTimeoutSeconds=8,
        tunAlias="singbox_tun",
    )
    return [state, gate, dog, config]


def test_gate_sample():
    parts = guard_sample()
    assert c.guard_report(*parts, NOW) == "REPORTED"
    assert c.guard_report(*parts, NOW, identities="mismatch") == "CLOSED"
    assert c.guard_report(*parts, NOW, consistent=False) == "UNKNOWN"
    assert c.guard_report(*parts, NOW, identities="verified") == "REPORTED"


@pytest.mark.parametrize(
    "index,field,age,expected",
    [
        (0, "checkedAt", 15, "REPORTED"),
        (0, "checkedAt", 15.0000001, "UNKNOWN"),
        (0, "lastProbe", 40, "REPORTED"),
        (0, "lastProbe", 40.0000001, "UNKNOWN"),
        (0, "coverageCheckedAt", 50, "REPORTED"),
        (0, "coverageCheckedAt", 50.0000001, "UNKNOWN"),
        (1, "updatedAt", 3, "REPORTED"),
        (1, "updatedAt", 3.0000001, "UNKNOWN"),
        (2, "updatedAt", 3, "REPORTED"),
        (2, "updatedAt", 3.0000001, "UNKNOWN"),
        (1, "updatedAt", -1, "REPORTED"),
        (1, "updatedAt", -1.0000001, "UNKNOWN"),
        (2, "updatedAt", -2, "REPORTED"),
        (2, "updatedAt", -2.0000001, "UNKNOWN"),
        (0, "checkedAt", -2.0000001, "UNKNOWN"),
        (0, "checkedAt", 90, "UNKNOWN"),
        (0, "guardianStartedAtUtc", 20, "UNKNOWN"),
        (0, "lastProbe", 0, "UNKNOWN"),
        (1, "observedGuardianCheckedAt", 1.0000001, "UNKNOWN"),
    ],
)
def test_guard_freshness(index, field, age, expected):
    parts = guard_sample()
    parts[index][field] = stamp(age)
    if field == "checkedAt":
        parts[1]["observedGuardianCheckedAt"] = stamp(age)
    assert c.guard_report(*parts, NOW) == expected


@pytest.mark.parametrize(
    "index,field,value,code",
    [
        (0, "status", "blocked", "CLOSED"),
        (0, "status", "checking", "UNKNOWN"),
        (0, "guardProcessId", False, "UNKNOWN"),
        (0, "networkPaused", True, "CLOSED"),
        (0, "diagnosticOnly", True, "UNKNOWN"),
        (0, "diagnosticOnly", 0, "UNKNOWN"),
        (0, "networkGateCoverage", False, "UNKNOWN"),
        (0, "protectionCoverage", "missing", "UNKNOWN"),
        (0, "toolProtectionCoverage", "unknown", "UNKNOWN"),
        (0, "reasons", ["test"], "UNKNOWN"),
        (0, "proxy", "http://127.0.0.1:10809", "CLOSED"),
        (0, "tunAlias", "other", "CLOSED"),
        (0, "lastProbeIp", c.B, "CLOSED"),
        (0, "lastProbe", None, "UNKNOWN"),
        (0, "checkedAt", "2026-12-16 16:00:00", "UNKNOWN"),
        (1, "permitsEnabled", False, "CLOSED"),
        (1, "permitsEnabled", "true", "UNKNOWN"),
        (1, "persistentVerified", False, "CLOSED"),
        (1, "persistentVerified", 1, "UNKNOWN"),
        (1, "status", "closed", "CLOSED"),
        (2, "pid", 0, "UNKNOWN"),
        (3, "approvedExitIps", [], "UNKNOWN"),
        (3, "probeIntervalSeconds", 10, "UNKNOWN"),
        (3, "probeTimeoutSeconds", 0, "UNKNOWN"),
        (3, "proxyPort", 10809, "CLOSED"),
    ],
)
def test_guard_fields(index, field, value, code):
    parts = guard_sample()
    parts[index][field] = value
    assert c.guard_report(*parts, NOW) == code


def test_guard_bad_read():
    for idx in range(4):
        parts = guard_sample()
        parts[idx] = {}
        assert c.guard_report(*parts, NOW) == "UNKNOWN"


def test_probe_cap():
    parts = guard_sample()
    parts[3].update(probeIntervalSeconds=120, probeTimeoutSeconds=60)
    parts[0]["lastProbe"] = stamp(41)
    assert c.guard_report(*parts, NOW) == "UNKNOWN"


@pytest.mark.parametrize(
    "ip,tun,usable,expected",
    [
        ("2606:4700:4700::1111", False, True, "CANDIDATE"),
        ("2606:4700:4700::1111", True, True, "NOT_SEEN"),
        ("2606:4700:4700::1111", False, False, "NOT_SEEN"),
        ("fe80::4", False, True, "NOT_SEEN"),
        ("fd12::1", False, True, "NOT_SEEN"),
        ("::1", False, True, "NOT_SEEN"),
        ("ff02::1", False, True, "NOT_SEEN"),
        ("bad", False, True, "UNKNOWN"),
    ],
)
def test_route(ip, tun, usable, expected):
    # 文本样本，不执行网络查询。下一跳字段刻意使用链路本地地址。
    assert c.route_v6(True, [dict(source=ip, is_tun=tun, usable=usable, next_hop="fe80::1")]) == expected


def test_partial_routes():
    assert c.route_v6(False, [None]) == "UNKNOWN"
    assert c.route_v6(True, [None, None]) == "NOT_SEEN"
    assert (
        c.route_v6(False, [None, dict(source="2606:4700:4700::1111", is_tun=False, usable=True)])
        == "CANDIDATE"
    )


def test_parse_providers():
    cf = c.extract_geo("CF", f"ip={c.A}\nloc=US\ncolo=NRT\nwarp=off\ngateway=off\n", c.A)
    assert cf == {
        "kind": "OK",
        "country": "US",
        "provider": "CF",
        "colo": "NRT",
        "warp": "off",
        "gateway": "off",
    }
    cf = c.extract_geo("CF", f"ip={c.A}\nloc=RU\nwarp=plus", c.A)
    assert cf["gateway"] == "unknown" and cf["warp"] == "plus" and cf["country"] == "RU"
    legacy = c.extract_geo(
        "IPINFO_PUBLIC", '{"ip":"192.0.2.10","country":"US","org":"AS64500 Example"}', c.A
    )
    lite = c.extract_geo(
        "IPINFO_LITE",
        '{"ip":"192.0.2.10","country":"United States","country_code":"US","asn":"AS64500"}',
        c.A,
    )
    assert legacy == lite == {"kind": "OK", "country": "US", "provider": "IPINFO", "asn": 64500}
    assert c.extract_geo("CF", f"ip={c.B}\nloc=RU", c.A) == {
        "kind": "EXIT_CHANGED",
        "seen_ip": c.B,
        "country": "RU",
    }


@pytest.mark.parametrize(
    "source,body",
    [
        ("CF", "ip=192.0.2.10\nip=192.0.2.10\nloc=US"),
        ("CF", "ip=192.0.2.10\nloc=RU\nloc=US"),
        ("CF", "<html>error"),
        ("CF", "ip=192.0.2.10\nloc=XX"),
        ("CF", "ip=192.0.2.10\nloc=T1"),
        ("CF", "ip=192.0.2.10\nloc=" + "X" * 65537),
        ("CF", "ip=zz\nloc=US"),
        ("IPINFO_LITE", '{"ip":"192.0.2.10","country":"US"}'),
        ("IPINFO_PUBLIC", '{"ip":"192.0.2.10","country_code":"US"}'),
        ("IPINFO_PUBLIC", '{"ip":"192.0.2.10","country":"US","country":"RU"}'),
        ("IPINFO_PUBLIC", "[]"),
        ("OTHER", "ip=192.0.2.10\nloc=US"),
    ],
    ids=[
        "duplicate-ip",
        "duplicate-country",
        "html",
        "unknown-code",
        "special-code",
        "over-64KiB",
        "bad-ip",
        "lite-missing",
        "public-missing",
        "json-duplicate",
        "json-array",
        "unknown-provider",
    ],
)
def test_parse_rejected(source, body):
    with pytest.raises(ValueError):
        c.extract_geo(source, body, c.A)


@pytest.mark.parametrize(
    "samples,expected",
    [
        ([], "UNKNOWN"),
        ([("a", None)], "UNKNOWN"),
        ([("http", 30)], "GREEN"),
        ([("http", -30)], "GREEN"),
        ([("http", 30.1)], "YELLOW"),
        ([("http", 120), ("b", 121)], "YELLOW"),
        ([("http", 125)], "YELLOW"),
        ([("same", 200), ("same", 210)], "YELLOW"),
        ([("unknown", 150), ("a", 140)], "YELLOW"),
        ([("a", -180), ("b", 170)], "YELLOW"),
        ([("a", 120.01), ("b", 173)], "RED"),
        ([("a", -130), ("b", -170)], "RED"),
    ],
)
def test_time_decision(samples, expected):
    assert c.clock_status(samples, verified_groups={"a", "b"}) == expected


def test_time_source():
    h = "Thu, 01 Jan 1970 00:03:00 GMT"
    assert c.clock_hint(h, 8, 12, 4) == 170
    assert c.clock_hint(h, 8, 12, 4, age="5") is None
    assert c.clock_hint(h, 8, 12, 4, cache_hit=True) is None
    assert c.clock_hint(h, 8, 12, 0.2) is None
    assert c.clock_hint(h, 11, 10, 1) is None
    assert c.clock_hint(h, 8, 13, 5) is None
    assert c.clock_hint("broken", 8, 9, 1) is None


def test_history_and_cache():
    old = dict(
        ip_key="A",
        route_key="r",
        source="CF",
        target="trace",
        country="US",
        approved=True,
        outcome="OK",
        epoch="old",
    )
    new = old | dict(country="RU", epoch="new")
    assert c.comparable(old, new) == "US->RU"
    for k in ("ip_key", "source", "target", "route_key", "outcome", "approved"):
        assert c.comparable(old, new | {k: "different"}) is None
    sample = new | dict(revision=3, request_id="abc", started=40, received=42, expires=50)
    assert c.current_sample(sample, sample, 49)
    for k in ("ip_key", "epoch", "revision", "request_id", "source", "route_key", "target"):
        assert not c.current_sample(sample, sample | {k: "other"}, 49)
    assert not c.current_sample(sample, sample, 50)
    assert not c.current_sample(sample, sample, 41)


def test_backoff_across_restart():
    assert c.cooldown(now_ms=1200, last_ms=1000, gap_s=300) == 299800
    assert c.cooldown(now_ms=301000, last_ms=1000, gap_s=300) == 0
    assert c.cooldown(now_ms=301000, last_ms=1000, gap_s=300, server_until_ms=451000) == 150000
    assert c.cooldown(now_ms=100, last_ms=1000, gap_s=300) is None
    assert c.cooldown(now_ms=1000, last_ms=1, gap_s=300, trusted=False) is None
    assert c.cooldown(now_ms=1000, last_ms=1, gap_s=300, server_until_ms=9999999999) is None


def test_individual_breaker():
    a = c.advance_limit("RUN", 0, "TIMEOUT")
    assert a == ("RUN", 1) and c.advance_limit(*a, "LOCAL_OFFLINE") == a
    b = c.advance_limit(*a, "HTTP_429")
    assert b == ("PAUSED", 2)
    assert c.advance_limit(*b, "OK") == b and c.advance_limit(*b, "OK", manual=True, ready=False) == b
    assert c.advance_limit(*b, "OK", manual=True, ready=True) == ("RUN", 0)
    assert c.advance_limit("RUN", 0, "TLS_INVALID") == ("SECURITY_HOLD", 0)
    assert c.advance_limit("RUN", 0, "OK") == ("RUN", 0)


def test_recovery():
    a = dict(good=True, scope="A", epoch="one", batch="first", mono=10)
    b = a | dict(batch="later", mono=310)
    assert c.resolved_by_pair(a, b)
    for patch in (
        dict(mono=309),
        dict(scope="B"),
        dict(epoch="new"),
        dict(good=False),
        dict(batch="first"),
    ):
        assert not c.resolved_by_pair(a, b | patch)
