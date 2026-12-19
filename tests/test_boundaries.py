import pytest
from contract import A, B, ip_key, export_row, paired, current_sample, route_v6


def row(ip=A):
    return dict(
        ip=ip,
        at_ms=100,
        source="CLOUDFLARE",
        color="YELLOW",
        asn=64501,
        country="US",
        raw_headers="Bearer secret",
        token="secret",
        proxy="admin:secret@127.0.0.1",
        local_path="sensitive",
        memo="=SUM(A1:A2)",
        ip_token="local-key",
    )


def test_report_field_whitelist():
    result = export_row(row(), bytes(32))
    assert set(result) == {"at_ms", "source", "color", "alias", "ip", "asn", "country"}
    assert result["ip"] == "192.0.2.*"
    for text in [A, "secret", "sensitive", "SUM(", "local-key", "127.0.0.1"]:
        assert text not in str(result)


def test_per_report_identity():
    v6 = "2001:db8:aaaa:bbbb::1234"
    assert export_row(row(v6), bytes(32))["ip"] == "2001:db8:aaaa::/48"
    assert export_row(row(), bytes(32))["alias"] != export_row(row(), b"k" * 32)["alias"]
    assert ip_key(bytes(32), v6) == ip_key(bytes(32), "2001:0DB8:AAAA:BBBB:0:0:0:1234")
    with pytest.raises(ValueError):
        ip_key(b"short", A)


def test_one_explicit_ip_only():
    assert export_row(row(), bytes(32), confirmed_ip=A)["ip"] == A
    assert export_row(row(B), bytes(32), confirmed_ip=A)["ip"] != B
    assert export_row(row(), bytes(32))["ip"] != A


@pytest.mark.parametrize(
    "field,payload",
    [
        ("ip", "fe80::1%work"),
        ("source", "=formula"),
        ("at_ms", "secret"),
        ("country", "@external"),
        ("color", "invalid"),
    ],
)
def test_export_bad_fields(field, payload):
    with pytest.raises(ValueError):
        export_row(row() | {field: payload}, b"?" * 32)


def cohort():
    a = dict(
        outcome="OK",
        epoch="x",
        batch="test",
        revision=1,
        ip_key="token",
        route_key="main",
        provider="CF",
        received=10,
        started=5,
        expires=125,
        target="trace",
        request_id="11",
        source="CF",
    )
    return a, a | dict(
        provider="IPINFO", received=100, source="IPINFO_LITE", target="lite", request_id="22"
    )


def test_boundary_90():
    a, b = cohort()
    assert paired(a, b) and paired(b, a)
    assert not paired(a, b | {"received": 100.001})
    assert not paired(a, a)
    assert not paired(b, b | {"source": "IPINFO_PUBLIC"})
    assert not current_sample(a | dict(expires=None), a, 50)


@pytest.mark.parametrize(
    "field", ["epoch", "revision", "batch", "ip_key", "route_key", "provider", "outcome", "received"]
)
def test_source_pair_conflict(field):
    a, b = cohort()
    assert not paired(a, b | {field: "different"})


@pytest.mark.parametrize("addr", ["::ffff:1.1.1.1", "fec0::2", "2001:db8::1", "::"])
def test_no_v6_overstatement(addr):
    assert route_v6(True, [dict(source=addr, usable=True, is_tun=False)]) == "NOT_SEEN"
