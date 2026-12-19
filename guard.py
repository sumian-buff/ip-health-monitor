"""Read-only adapter for the four existing ClaudeNetworkGuard reports."""

from __future__ import annotations

import ipaddress
import os
import time

import psutil
from contract import TICKS, _fresh_close, fresh, guard_report, ticks
from localdata import GUARD, read_json


def get_obj(path):
    try:
        return read_json(path)
    except Exception:
        return {}


def approved(cfg):
    try:
        addresses = cfg["approvedExitIps"]
        if not isinstance(addresses, list) or not addresses or len(addresses) > 128:
            return []
        if any(type(x) is not str or "%" in x for x in addresses):
            return []
        return sorted(set(str(ipaddress.ip_address(v)) for v in addresses))
    except (KeyError, ValueError, TypeError):
        return []


def guard_identity(state, gate, dog, root=GUARD):
    ps = root / "runtime" / "PowerShell" / "pwsh.exe"
    cases = [
        (state, "guardProcessId", "guardianStartedAtUtc", ps),
        (gate, "ownerPid", "ownerStartedAtUtc", root / "CngNetworkGate.exe"),
        (dog, "pid", "startedAtUtc", ps),
    ]
    result = "verified"
    for obj, key, stamp, expected in cases:
        try:
            if type(obj[key]) is not int or obj[key] <= 0:
                return "invalid"
            process = psutil.Process(obj[key])
            with process.oneshot():
                if abs(process.create_time() - ticks(obj[stamp]) / TICKS) > 0.01:
                    return "mismatch"
                path = process.exe()
                if not path:
                    result = "unavailable"
                elif os.path.normcase(path) != os.path.normcase(str(expected)):
                    return "mismatch"
        except psutil.AccessDenied:
            result = "unavailable"
        except psutil.NoSuchProcess:
            return "mismatch"
        except Exception:
            result = "invalid"
    return result


def settings_key(cfg):
    procs = cfg.get("requiredProcesses", [])
    if isinstance(procs, list):
        procs = [(p.get("name"), p.get("path")) for p in procs if isinstance(p, dict)]
        procs = sorted(procs, key=str)
    else:
        procs = []
    return [
        cfg.get("proxyPort"),
        cfg.get("tunAlias"),
        approved(cfg),
        procs,
        cfg.get("probeIntervalSeconds"),
        cfg.get("probeTimeoutSeconds"),
    ]


def _expiry(state, gate, dog, cfg):
    return min(
        ticks(state["checkedAt"]) + 15 * TICKS,
        ticks(state["coverageCheckedAt"]) + 50 * TICKS,
        ticks(state["lastProbe"])
        + min(40, cfg["probeIntervalSeconds"] + cfg["probeTimeoutSeconds"] + 2) * TICKS,
        ticks(gate["updatedAt"]) + 3 * TICKS,
        ticks(dog["updatedAt"]) + 3 * TICKS,
    )


def sample(root=GUARD, reader=get_obj, check=guard_identity):
    for pause in (0, 0.025, 0.075):
        if pause:
            time.sleep(pause)
        before = reader(root / "config.json")
        first = reader(root / "state.json")
        gate = reader(root / "network-gate-state.json")
        dog = reader(root / "network-gate-watchdog.json")
        state = reader(root / "state.json")
        cfg = reader(root / "config.json")
        stable = first == state and before == cfg
        now = time.time_ns() // 100
        explicit = any(_fresh_close(s, now, gate=False) for s in (first, state)) or _fresh_close(
            gate, now, gate=True
        )
        base = guard_report(state, gate, dog, cfg, now, consistent=stable)
        # A stale PID is not proof that the currently running instance is wrong.
        identity = check(state, gate, dog, root) if base == "REPORTED" else "unavailable"
        now = time.time_ns() // 100
        result = (
            "CLOSED"
            if explicit
            else guard_report(state, gate, dog, cfg, now, consistent=stable, identities=identity)
        )
        left = 0
        if result == "REPORTED":
            left = max(0, (_expiry(state, gate, dog, cfg) - now) / TICKS)
        if result != "UNKNOWN" or pause == 0.075:
            break
    probe = 0
    seen = None
    if stable:
        try:
            t = ticks(state["lastProbe"])
            if (
                fresh(now, t, min(40, cfg["probeIntervalSeconds"] + cfg["probeTimeoutSeconds"] + 2))
                and fresh(now, ticks(state["checkedAt"]), 15)
                and isinstance(state["lastProbeIp"], str)
                and ticks(state["guardianStartedAtUtc"]) <= t <= ticks(state["checkedAt"])
            ):
                seen = str(ipaddress.ip_address(state["lastProbeIp"]))
                probe = t
        except (ValueError, KeyError, TypeError, OverflowError):
            pass
    instances = [
        state.get("guardianStartedAtUtc"),
        gate.get("ownerStartedAtUtc"),
        dog.get("startedAtUtc"),
    ]
    if not stable or not all(isinstance(x, str) for x in instances):
        instances = None
    return dict(
        report=result,
        identity=identity,
        expires=time.monotonic() + left,
        probe=probe,
        seen=seen,
        instances=instances,
        cfg=cfg if before == cfg else {},
        stable=stable,
    )
