import asyncio
import datetime as dt
import ssl
import socket
import pytest
import httpx
from conftest import *
from sources import retry_after, failure


def mocked(site, handler, *, timeout=1, token=None, cancel=False, port=10808):
    called = []

    def factory(**kw):
        assert kw["proxy"] == f"http://127.0.0.1:{port}" and kw["verify"] is True
        assert kw["follow_redirects"] is False and not kw["trust_env"] and not kw["cookies"]
        assert not kw["auth"]

        def validate(req):
            assert req.method == "GET" and str(req.url) == sources.URL[site]
            assert req.headers["Accept-Encoding"] == "identity"
            assert not req.headers.get("Cookie")
            assert ("Authorization" in req.headers) == (site == "IPINFO_LITE")
            if site == "IPINFO_LITE":
                assert req.headers["Authorization"] == f"Bearer {token}" and token not in str(req.url)
            called.append(site)
            return handler(req)

        del kw["proxy"]
        return httpx.AsyncClient(transport=httpx.MockTransport(validate), **kw)

    cancelled = threading.Event()
    if cancel:
        cancelled.set()
    result = asyncio.run(
        sources.perform(dict(source=site), ADDR, port, timeout, 45, token, cancelled, client=factory)
    )
    return result, called


def test_cloudflare():
    data = f"ip={ADDR}\nloc=US\nwarp=off\ngateway=off\ncolo=LAX\n"
    result, called = mocked("CLOUDFLARE", lambda _: httpx.Response(200, text=data))
    assert called == ["CLOUDFLARE"] and result["country"] == "US" and result["colo"] == "LAX"


def test_lite():
    token = "test_ABC998"
    result, called = mocked(
        "IPINFO_LITE",
        lambda _: httpx.Response(
            200, json={"ip": ADDR, "country_code": "RU", "country": "Russia", "asn": "AS64497"}
        ),
        token=token,
    )
    assert result["country"] == "RU" and result["asn"] == 64497 and token not in repr(result)
    result, called = mocked("IPINFO_PUBLIC", lambda _: None, token=token)
    assert result["kind"] == "FORMAT" and called == []


@pytest.mark.parametrize(
    "payload,code,headers,why",
    [
        (b"<html>verify</html>", 200, {}, "CHALLENGE"),
        (b"challenge", 200, {"cf-mitigated": "challenge"}, "CHALLENGE"),
        (b"hi", 302, {"Location": "https://example.org/"}, "UNEXPECTED_REDIRECT"),
        (b"no", 401, {}, "HTTP_401"),
        (b"no", 403, {}, "HTTP_403"),
        (b"no", 429, {}, "HTTP_429"),
        (b"no", 451, {}, "HTTP_OTHER"),
        (b"xxx", 503, {}, "HTTP_OTHER"),
        (b"x" * 65537, 200, {}, "FORMAT"),
        (b"x", 200, {"content-length": "10000000000"}, "FORMAT"),
        (b"ip=192.0.2.11\nip=192.0.2.11\nloc=US", 200, {}, "FORMAT"),
        (b"ip=192.0.2.11\nloc=ZZ", 200, {}, "FORMAT"),
        (b"ip=198.51.100.3\nloc=??", 200, {}, "EXIT_CHANGED"),
    ],
    ids=lambda v: "bytes" + str(len(v)) if isinstance(v, bytes) else None,
)
def test_reject(payload, code, headers, why):
    result, called = mocked(
        "CLOUDFLARE", lambda _: httpx.Response(code, content=payload, headers=headers)
    )
    assert called == ["CLOUDFLARE"] and result["kind"] == why
    if code == 429:
        assert result["server"] >= result["captured"] + 2699000


def test_timeout():
    async def wait(req):
        await asyncio.sleep(0.3)
        return httpx.Response(200, text="hi")

    result, calls = mocked("CLOUDFLARE", wait, timeout=0.08)
    assert result["kind"] == "TIMEOUT" and len(calls) == 1 and result["elapsed"] < 250


def test_no_call():
    assert mocked("IPINFO_PUBLIC", lambda _: None, cancel=True)[1] == []
    assert mocked("UNTRUSTED", lambda _: None)[1] == []
    assert mocked("CLOUDFLARE", lambda _: None, port=70000)[1] == []


def test_dual_no_login_hosts():
    assert set(sources.URL.values()) == {
        "https://api.ipquery.io/?format=json",
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://ipinfo.io/json",
        "https://api.ipinfo.io/lite/me",
        "https://api6.ipify.org?format=json",
        "https://api.ipify.org?format=json",
        "https://api64.ipify.org?format=json",
    }
    assert sources.targets(ld.read_json(ld.ASSET / "config.json")) == ["CLOUDFLARE", "IPINFO_PUBLIC"]


@pytest.mark.parametrize(
    "exc,kind",
    [
        (ssl.SSLCertVerificationError(), "TLS_INVALID"),
        (ConnectionRefusedError(), "REFUSED"),
        (httpx.ConnectError("CERTIFICATE_VERIFY_FAILED"), "TLS_INVALID"),
        (socket.gaierror(), "DNS"),
        (httpx.ProxyError("refused"), "PROXY_REFUSED"),
        (httpx.ReadTimeout("timeout"), "TIMEOUT"),
    ],
)
def test_socket_failures(exc, kind):
    def throw(req):
        raise exc

    r, calls = mocked("CLOUDFLARE", throw)
    assert r["kind"] == kind and calls == ["CLOUDFLARE"]


def test_retry():
    at = 1_000_000
    assert retry_after("300", at, 429, 45) == at + 300000
    assert retry_after("Thu, 01 Jan 1970 01:00:00 GMT", at, 429, 45) == 3600000
    assert retry_after("?", at, 429, 45) == at + 2700000
    assert retry_after("999999999999999999999", at, 429, 45) >= at + 8 * 86400000
    assert retry_after("", at, 401, 45) == None


def test_ipv6():
    v6 = "2606:4700:4700::1111"
    r, _ = mocked("PROXY_V6", lambda _: httpx.Response(200, json={"ip": v6}))
    assert r["kind"] == "OK" and r["seen_ip"] == v6
    for v in ("fe80::1111", "::1", "fc00::1", "2001:db8::1", ADDR):
        r, _ = mocked("PROXY_V6", lambda _: httpx.Response(200, json={"ip": v}))
        assert r["kind"] == "FORMAT"


@pytest.mark.parametrize("code,h,expected",[
    (200,{},"OK"),(200,{"Age":"3"},"FORMAT"),(200,{"CF-Cache-Status":"HIT"},"FORMAT"),
    (302,{"Location":"https://invalid.example"},"UNEXPECTED_REDIRECT"),(429,{"Retry-After":"600"},"HTTP_429")])
def test_V41_ipify_scope_and_response_control(code,h,expected):
    def answer(req):
        assert req.headers["Cache-Control"]=="no-cache, no-store"
        return httpx.Response(code,headers=h,json={"ip":ADDR})
    result,calls=mocked("SHIELD4",answer)
    assert calls==["SHIELD4"] and result["kind"]==expected
    assert ADDR not in str(result) and "seen_ip" not in result
    if code==429:assert result["server"] is not None
