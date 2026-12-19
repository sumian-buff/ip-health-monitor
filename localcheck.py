"""Local configuration inference. Never reads cookies or process command lines."""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import socket
import time
import winreg

import psutil
import routes
from guard import approved, settings_key
from localdata import MANAGED, USERSET, read_json

INTERNET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
ENV = "http_proxy https_proxy all_proxy no_proxy".split()
DOMAINS = {
    "PAYPAL": ("paypal.com","www.paypal.com"),
    "CHATGPT": ("chatgpt.com", "auth.openai.com", "api.openai.com"),
    "CODEX_CLI": ("chatgpt.com", "api.openai.com"),
    "CLAUDE_CODE": ("api.anthropic.com", "claude.ai", "console.anthropic.com", "platform.claude.com"),
    "CLAUDE_WEB": ("claude.ai", "www.claude.ai"),
    "GEMINI": ("gemini.google.com", "accounts.google.com"),
    "GOOGLE": ("www.google.com", "accounts.google.com", "www.youtube.com"),
}


def matches(rule, host, env=False, port=443):
    token = rule.strip().lower()
    host=host.lower().rstrip(".")
    if not token or token == "<local>":
        return False
    if token.count(":") == 1:
        token, _, n = token.rpartition(":")
        if n != str(port):
            return False
    token=token.rstrip(".")
    if not token:return False
    if env and token.startswith("."):
        return host.endswith(token) or host==token[1:]
    if env and "*" not in token:
        return host == token or host.endswith("." + token)
    return fnmatch.fnmatchcase(host, token)


def hits(raw, env=False):
    tokens = re.split(r"[;,\s]+", raw)
    return [
        subject
        for subject, hosts in DOMAINS.items()
        if any(matches(rule, host, env) for rule in tokens for host in hosts)
    ]


def system_config(expected):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET) as key:

        def value(name, default=""):
            try:
                return winreg.QueryValueEx(key, name)[0]
            except FileNotFoundError:
                return default

        enabled, server, bypass, pac = (
            value("ProxyEnable", 0),
            value("ProxyServer"),
            value("ProxyOverride"),
            value("AutoConfigURL"),
        )
    server = server.lower().strip()
    host = expected.removeprefix("http://")
    if "=" in server:
        pairs = [x.split("=", 1) for x in server.split(";") if "=" in x]
        kv = {k.strip(): v.strip() for k, v in pairs}
        valid = len(pairs) == len(kv) and kv.get("https") == host and kv.get("http") == host
    else:
        valid = server in (host, expected)
    state = "UNKNOWN" if pac else "OK" if enabled == 1 and valid else "CHANGED"
    show = server if re.fullmatch(r"(?:http://)?127\.0\.0\.1:\d{1,5}", server) else "非预期设置"
    if not enabled:
        show = "已关闭"
    if pac:
        show = "PAC 脚本"
    return state, show, [enabled, server, sorted(bypass.lower().split(";")), bool(pac)], hits(bypass) if enabled and not pac else []


def env_fields(path):
    env = read_json(path).get("env", {})
    if not isinstance(env, dict):
        raise ValueError("ENV_SHAPE")
    out = {}
    for key, val in env.items():
        k = key.lower()
        if k not in ENV:
            continue
        if type(val) is not str or len(val) > 8192:
            raise ValueError("ENV_FIELD")
        v = val.strip().lower()
        if k in out and out[k] != v:
            raise ValueError("ENV_CONFLICT")
        out[k] = v
    return out


def claude_config(expected):
    def optional(file):
        try:return env_fields(file)
        except FileNotFoundError:return {}
    managed,user=optional(MANAGED),optional(USERSET)
    # Read managed and user configuration separately. Disagreement is never
    # treated as proof of actual process routing.
    combined = user | managed
    missing = any(not combined.get(k) for k in ("http_proxy", "https_proxy"))
    bad = any(
        v.rstrip("/") != expected
        for e in (managed, user)
        for k, v in e.items()
        if k in ("http_proxy", "https_proxy", "all_proxy") and v
    )
    hit = any("CLAUDE_CODE" in hits(e.get("no_proxy", ""), True) for e in (managed, user))
    state = "CHANGED" if bad else "UNKNOWN" if missing else "OK"
    return state, [managed, user], hit


def processes(cfg):
    wanted = {
        p["name"].casefold() + ".exe": os.path.normcase(p["path"]) for p in cfg["requiredProcesses"]
    }
    if set(wanted) != {"v2rayn.exe", "sing-box.exe", "xray.exe"}:
        return "UNKNOWN", []
    owners = {
        c.pid
        for c in psutil.net_connections("tcp")
        if c.status == psutil.CONN_LISTEN
        and c.laddr.port == cfg["proxyPort"]
        and c.laddr.ip in ("127.0.0.1", "0.0.0.0", "::")
    }
    if not owners or None in owners:
        return "UNKNOWN", []
    if len(owners) != 1:
        return "CHANGED", []
    owner = next(iter(owners))
    p = psutil.Process(owner)
    name = p.name().casefold()
    path = p.exe()
    if not path:
        return "UNKNOWN", []
    if name != "xray.exe" or wanted[name] != os.path.normcase(path):
        return "CHANGED", []
    found = {"xray.exe": (p.pid, p.create_time())}
    for proc in psutil.process_iter(["name"]):
        key = (proc.info["name"] or "").casefold()
        if key not in wanted or key in found:
            continue
        try:
            if os.path.normcase(proc.exe()) == wanted[key]:
                found[key] = (proc.pid, proc.create_time())
        except psutil.Error:
            continue
    return ("OK" if len(found) == len(wanted) else "UNKNOWN"), found


def safe_get(fn, default, *args):
    try:
        return fn(*args)
    except Exception:
        return default


def inspect(cfg, secret_digest, *, prior=None, full=True):
    alias = cfg.get("tunAlias")
    port = cfg.get("proxyPort")
    if (
        type(port) is not int
        or not 1 <= port <= 65535
        or not approved(cfg)
        or not isinstance(alias, str)
        or not re.fullmatch(r"[a-zA-Z0-9_ .-]{3,64}", alias)
    ):
        return dict(
            status="UNKNOWN", v6="UNKNOWN", bypass=[], stamp=time.monotonic(), error="GUARD_CONFIG"
        )
    expected = f"http://127.0.0.1:{port}"
    sys_state, shown, sys_values, bypasses = safe_get(
        system_config, ("UNKNOWN", "未读取", None, []), expected
    )
    code, code_values, excluded = safe_get(claude_config, ("UNKNOWN", None, False), expected)
    if excluded:
        bypasses.append("CLAUDE_CODE")
    listener, procs = safe_get(processes, ("UNKNOWN", []), cfg)
    stats = safe_get(psutil.net_if_stats, {})
    addrs = safe_get(psutil.net_if_addrs, {})
    active = {k for k, v in stats.items() if v.isup}
    host_addrs = sorted(
        (key, a.address.split("%")[0])
        for key, items in addrs.items()
        if key in active
        for a in items
        if a.family in (socket.AF_INET, socket.AF_INET6)
    )
    tun = safe_get(routes.interface, None, alias)
    ready = bool(tun and alias in active and addrs.get(alias))
    table = safe_get(routes.table, None)
    has_link = any(
        k != alias
        and not ipaddress.ip_address(a).is_loopback
        and not ipaddress.ip_address(a).is_link_local
        and not ipaddress.ip_address(a).is_unspecified
        for k, a in host_addrs
    )
    comparable = secret_digest(
        "logical", settings_key(cfg)[:2], settings_key(cfg)[3], sys_values, code_values
    )
    changing = secret_digest("topology", procs, tun, host_addrs, table) if table is not None else None
    if full or prior is None or prior.get("topology") != changing:
        v6,iface=safe_get(routes.details,("UNKNOWN",""),table,tun)
    else:
        v6 = prior["v6"]
        iface=prior.get("iface","")
    if shown == "已关闭" and listener == "UNKNOWN" and not ready and code != "CHANGED":
        # The proxy application can start after the desktop. While its listener
        # and TUN are both absent, do not mistake startup order for replacement.
        status = "UNKNOWN"
    elif "CHANGED" in (sys_state, code, listener):
        status = "CHANGED"
    elif "UNKNOWN" in (sys_state, code, listener) or not ready or not has_link or table is None:
        status = "UNKNOWN"
    elif bypasses:
        status = "BYPASS"
    else:
        status = "OK"
    return dict(
        status=status,
        system=sys_state,
        system_display=shown,
        code=code,
        listener=listener,
        tun=ready,
        connected=has_link,
        route=comparable,
        topology=changing,
        v6=v6,
        iface=iface,
        port=port,
        tun_alias=alias,
        approved=secret_digest("approval", approved(cfg)),
        stamp=time.monotonic(),
        bypass=sorted(set(bypasses)),
        settings=secret_digest("cfg", settings_key(cfg)),
    )


def match(pin, local, g, epoch_ticks):
    """Determine readiness without exposing a raw address to the presentation layer."""
    if not pin:
        return "PENDING", "UNKNOWN", "UNBOUND"
    cfg = g.get("cfg", {})
    probe = g.get("probe", 0)
    if probe and probe >= epoch_ticks and g.get("seen") and g["seen"] != pin["ip"]:
        return "MISMATCH", "OK", "GUARD_EXIT"
    if not approved(cfg):
        return "UNKNOWN", "UNKNOWN", "GUARD_CONFIG"
    if pin["ip"] not in approved(cfg) or (
        local.get("approved") and pin["approval"] != local["approved"]
    ):
        return "MISMATCH", "UNKNOWN", "APPROVAL"
    if cfg.get("proxyPort") != pin["port"] or cfg.get("tunAlias") != pin["tun"]:
        return "OK", "CHANGED", "PORT_TUN"
    if local.get("status") == "CHANGED":
        return "OK", "CHANGED", "PROXY_CHANGE"
    if local.get("status") not in ("OK","BYPASS"):
        return "OK", "UNKNOWN", "LOCAL_INCOMPLETE"
    if local.get("route") != pin["route"]:
        return "OK", "CHANGED", "SETTINGS"
    if g.get("report") != "REPORTED":
        return "OK", "OK", "GUARD"
    if probe < epoch_ticks:
        return "OK", "OK", "NEW_PROBE"
    return "OK", "OK", "OK"
