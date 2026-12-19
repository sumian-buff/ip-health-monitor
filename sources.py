"""Outbound allowlist. No login endpoints, redirects, environment proxies or plaintext HTTP targets."""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import re
import socket
import ssl
import time
from email.utils import parsedate_to_datetime

import httpx
from contract import clock_hint, extract_geo, response_outcome, strict_json
from localdata import LocalStore, now

URL = {
    "SHIELD4": "https://api.ipify.org?format=json",
    "SHIELD6": "https://api64.ipify.org?format=json",
    "IPQUERY": "https://api.ipquery.io/?format=json",
    "CLOUDFLARE": "https://www.cloudflare.com/cdn-cgi/trace",
    "IPINFO_PUBLIC": "https://ipinfo.io/json",
    "IPINFO_LITE": "https://api.ipinfo.io/lite/me",
    "PROXY_V6": "https://api6.ipify.org?format=json",
}
BUCKET = {"IPQUERY":"REPUTATION","CLOUDFLARE": "CF", "IPINFO_PUBLIC": "IPINFO", "IPINFO_LITE": "IPINFO", "PROXY_V6": "PROXY_V6"}
BUCKETS = ("CF", "IPINFO", "PROXY_V6","REPUTATION")
MAX_BODY = 65536
DAY = 86_400_000
LAST_TIME = 253402300799000


def targets(cfg):
    sites = ["CLOUDFLARE", "IPINFO_LITE" if cfg["sources"]["ipinfo_plan"] == "lite" else "IPINFO_PUBLIC"]
    if cfg["ipv6"]["proxy_observation"]:
        sites.append("PROXY_V6")
    return sites


def retry_after(text, at, status, interval):
    value = None
    raw = (text or "").strip()
    if re.fullmatch(r"\d+", raw, re.ASCII):
        seconds = int(raw) if len(raw) <= 12 else LAST_TIME // 1000
        value = min(LAST_TIME, at + seconds * 1000)
    elif raw:
        try:
            date = parsedate_to_datetime(raw)
            if date.tzinfo and date.utcoffset() == dt.timedelta(0):
                value = max(at, int(date.timestamp() * 1000))
        except (ValueError, TypeError, OSError, OverflowError):
            pass
    if status == 429 and value is None:
        value = at + interval * 60000
    return value


def failure(exc):
    stack = [exc]
    done = set()
    while stack:
        ex = stack.pop()
        if id(ex) in done:
            continue
        done.add(id(ex))
        if isinstance(ex, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(ex):
            return "TLS_INVALID"
        if isinstance(ex, (TimeoutError, httpx.TimeoutException)):
            return "TIMEOUT"
        if isinstance(ex, ConnectionRefusedError):
            return "REFUSED"
        if isinstance(ex, socket.gaierror):
            return "DNS"
        if ex.__cause__ is not None:
            stack.append(ex.__cause__)
        if ex.__context__ is not None:
            stack.append(ex.__context__)
    if isinstance(exc, httpx.ProxyError):
        return "PROXY_REFUSED"
    if isinstance(
        exc, (ValueError, TypeError, UnicodeError, RecursionError, OverflowError, httpx.DecodingError)
    ):
        return "FORMAT"
    return "CONNECT"


def decode(source, text, ip):
    if source in ("SHIELD4", "SHIELD6"):
        # No unbound egress lookup. Return only equality, never store the second IP.
        data = strict_json(text)
        if (not isinstance(data, dict) or set(data) != {"ip"} or
                type(data["ip"]) is not str or "%" in data["ip"] or type(ip) is not str):
            raise ValueError("SHIELD_FORMAT")
        expected, seen = ipaddress.ip_address(ip), ipaddress.ip_address(data["ip"])
        if expected.version != int(source[-1]):
            raise ValueError("SHIELD_FAMILY")
        return dict(kind="OK" if seen == expected else "EXIT_CHANGED")
    if source=="IPQUERY":
        from enrichment import decode_reputation
        return decode_reputation(text,ip)
    if source == "PROXY_V6":
        obj = strict_json(text)
        if not isinstance(obj, dict) or not isinstance(obj.get("ip"), str) or "%" in obj["ip"]:
            raise ValueError("IPV6")
        addr = ipaddress.IPv6Address(obj["ip"])
        if addr.ipv4_mapped or addr.is_multicast or addr.is_reserved or not addr.is_global:
            raise ValueError("IPV6")
        return dict(kind="OK", seen_ip=str(addr))
    return extract_geo("CF" if source == "CLOUDFLARE" else source, text, ip)


async def fetch(source, ip, port, timeout, interval, token, meta, *, protocol="http", client=httpx.AsyncClient):
    if type(port) is not int or not 1 <= port <= 65535 or source not in URL or protocol not in {"http","socks5h"}:
        raise ValueError("TARGET")
    headers = {
        "Accept-Encoding": "identity",
        "User-Agent": "IPHealthMonitor/4.1",
        "Accept": "text/plain" if source == "CLOUDFLARE" else "application/json",
    }
    if source.startswith("SHIELD"):
        if type(ip) is not str or "%" in ip or ipaddress.ip_address(ip).version != int(source[-1]):
            raise ValueError("SHIELD_PIN")
        headers["Cache-Control"] = "no-cache, no-store"
    if source == "IPINFO_LITE":
        headers["Authorization"] = "Bearer " + LocalStore.check_token(token)
    elif token is not None:
        raise ValueError("UNEXPECTED_CREDENTIAL")
    # One client per attempt. HTTPX defaults to no transport retries.
    async with client(
        proxy=f"{protocol}://127.0.0.1:{port}",
        trust_env=False,
        verify=True,
        follow_redirects=False,
        timeout=timeout,
        auth=None,
        cookies={},
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
    ) as http:
        start, mono = time.time(), time.monotonic()
        async with http.stream("GET", URL[source], headers=headers) as response:
            status = response.status_code
            h = response.headers
            meta.update(
                http_status=status, server=retry_after(h.get("Retry-After"), now(), status, interval)
            )
            classification = response_outcome(
                status, challenged=h.get("cf-mitigated", "").lower() == "challenge"
            )
            if classification != "CHECK_BODY":
                return dict(kind=classification)
            if "html" in h.get("content-type", "").lower():
                return dict(kind="CHALLENGE")
            if h.get("content-encoding", "identity").strip().lower() not in ("", "identity"):
                return dict(kind="FORMAT")
            size = h.get("content-length")
            if size is not None and (not size.isdecimal() or int(size) > MAX_BODY):
                return dict(kind="FORMAT")
            data = bytearray()
            async for chunk in response.aiter_bytes(chunk_size=4096):
                if len(chunk) + len(data) > MAX_BODY:
                    return dict(kind="FORMAT")
                data.extend(chunk)
            end, elapsed = time.time(), time.monotonic() - mono
            text = data.decode("utf-8-sig")
            if text.lstrip().startswith("<") or "cf-chl-" in text.lower():
                return dict(kind="CHALLENGE")
            if source.startswith("SHIELD") and (h.get("Age", "0") != "0" or any(
                    "hit" in h.get(k, "").lower() for k in ("cf-cache-status", "x-cache", "cache-status"))):
                return dict(kind="FORMAT")
            parsed = decode(source, text, ip)
            if parsed["kind"] == "OK" and source not in {"IPQUERY","PROXY_V6","SHIELD4","SHIELD6"}:
                parsed["delta"] = clock_hint(
                    h.get("Date"),
                    start,
                    end,
                    elapsed,
                    age=h.get("Age"),
                    cache_hit=any(
                        "hit" in h.get(k, "").lower()
                        for k in ("cf-cache-status", "x-cache", "cache-status")
                    ),
                )
            return parsed


async def perform(request, ip, port, timeout, interval, token, cancel, *, client=httpx.AsyncClient):
    meta = {}
    started = time.monotonic()
    job = None
    try:
        async with asyncio.timeout(timeout):
            if cancel.is_set():
                return dict(request, kind="CANCELLED")
            job = asyncio.create_task(
                fetch(request["source"], ip, port, timeout, interval, token, meta, protocol=request.get("protocol","http"),client=client)
            )
            while not job.done():
                if cancel.is_set():
                    return dict(request, **meta, kind="CANCELLED")
                await asyncio.wait([job], timeout=0.075)
            result = job.result()
    except Exception as ex:
        result = dict(kind=failure(ex))
    finally:
        if job is not None and not job.done():
            job.cancel()
            await asyncio.gather(job, return_exceptions=True)
    end = time.monotonic()
    if end - started > timeout and result["kind"] != "TLS_INVALID":
        result = {"kind": "TIMEOUT"}
    return dict(
        request,
        **meta,
        **result,
        started=started,
        received=end,
        captured=now(),
        elapsed=max(0, round((end - started) * 1000)),
    )


def run(request, ip, port, timeout, interval, token, cancel):
    return asyncio.run(perform(request, ip, port, timeout, interval, token, cancel))
