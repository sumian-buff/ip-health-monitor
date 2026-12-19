"""Per-user consent, UAC boundary and authenticated short-lived WFP service pulses."""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import subprocess
import sys
import time
import winreg
from pathlib import Path

import pythoncom
import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32pipe
import win32process
import win32security
import win32service
from win32com.shell import shell, shellcon

import contract
import localdata as ld

NAME = "IPHealthClaudeShield41"
PIPE = rf"\\.\pipe\{NAME}.Local.1"
REG = "SYSTEM\\CurrentControlSet\\Services\\" + NAME
RECEIPT = "shield-owner.bin"
HELPER = "IPHealthShield.exe"
TOKEN = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
SYSTEM_TICK = ctypes.windll.kernel32.GetTickCount64
SYSTEM_TICK.restype = ctypes.c_ulonglong
OUTCOMES = {"OPEN", "CLOSED", "BINDING", "PROXY", "INVALID", "CONFLICT", "UNCOVERED", "MISSING"}


def installed_client():
    target = ld.LOCAL / "Programs" / "IPHealthMonitor" / ld.VERSION / "IPHealthMonitor.exe"
    return bool(getattr(sys, "frozen", False) and Path(sys.executable) == target and target.resolve() == target)


def registration():
    """An unreadable service record never proves that protection is off or healthy."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REG) as key:
            image = winreg.QueryValueEx(key, "ImagePath")[0]
            expected = '"' + str(ld.GUARD.parent / NAME / HELPER) + '" --service'
            if not isinstance(image, str) or image.casefold() != expected.casefold():
                return "FOREIGN"
            if winreg.QueryValueEx(key, "Start")[0] != 2:
                return "STOPPED"
            return "PRESENT"
    except FileNotFoundError:
        try:
            (ld.GUARD.parent / NAME).stat()
            return "PARTIAL"
        except FileNotFoundError:
            return "NONE"
        except OSError:
            return "PARTIAL"
    except OSError:
        return "FOREIGN"


def read_consent(root):
    try:
        obj = contract.strict_json(ld.reveal(ld.filebytes(root / RECEIPT, 8192)).decode("utf-8"))
        if (set(obj) != {"app", "binding", "retry"} or obj["app"] != NAME
                or not TOKEN.fullmatch(obj["binding"]) or type(obj["retry"]) is not int
                or not 0 <= obj["retry"] <= 253402300799000):
            raise ValueError("RECEIPT")
        return obj
    except FileNotFoundError:
        return None
    except Exception:
        return {"broken": True}


def consent(root, binding, retry=0):
    path = root / RECEIPT
    if path.exists() and (path.resolve() != path or path.stat().st_file_attributes & 0x400):
        raise ValueError("RECEIPT_PATH")
    if binding is None:
        if path.exists():
            if read_consent(root).get("app") != NAME:
                raise ValueError("RECEIPT")
            path.unlink()
        return
    if not TOKEN.fullmatch(binding) or type(retry) is not int or not 0 <= retry <= 253402300799000:
        raise ValueError("RECEIPT")
    data = dict(app=NAME, binding=binding, retry=retry)
    ld.atomic(path, ld.protect(ld.canonical(data)))
    if read_consent(root) != data:
        raise ValueError("RECEIPT_VERIFY")


def identifier(pin, digest):
    if not pin or pin.get("profile") != "general":
        raise ValueError("PROFILE")
    return digest("shield41", pin["rev"], pin["key"].hex(), pin["route"].hex(),
                  pin["port"], pin["protocol"], pin["country"]).hex()


def run_helper(action, port, token):
    """Only the installed, embedded-hash-pinned helper receives the UAC request."""
    if action not in ("enable", "remove", "repair") or not installed_client():
        return 13
    if action != "remove" and (ld.GUARD.exists() or type(port) is not int
                               or not 1 <= port <= 65535 or not TOKEN.fullmatch(token)):
        return 13
    if registration() == "FOREIGN":
        return 12
    pythoncom.CoInitialize()
    try:
        from shield_build import SHA256  # generated in the build scratch directory
        binary = Path(sys.executable).parent / "_internal" / HELPER
        if binary != ld.ASSET / HELPER or binary.resolve() != binary:
            return 20
        sid = win32security.ConvertSidToStringSid(ld.user_sid())
        args = ["--" + action, sid]
        if action != "remove":
            args.extend((str(port), token))
        # Keep open without write or delete sharing through process creation.
        handle = win32file.CreateFile(str(binary), win32con.GENERIC_READ, win32con.FILE_SHARE_READ,
                                      None, win32con.OPEN_EXISTING, 0x00200000, None)
        try:
            size = win32file.GetFileSize(handle)
            if not 0 < size <= 1024 * 1024:
                return 20
            _, data = win32file.ReadFile(handle, size)
            if hashlib.sha256(data).hexdigest() != SHA256:
                return 20
            result = shell.ShellExecuteEx(
                fMask=shellcon.SEE_MASK_NOCLOSEPROCESS | 0x100 | 0x400,
                lpVerb="runas", lpFile=str(binary), lpParameters=subprocess.list2cmdline(args),
                lpDirectory=win32api.GetSystemDirectory(), nShow=win32con.SW_HIDE)
        finally:
            handle.Close()
        process = result["hProcess"]
        try:
            if win32event.WaitForSingleObject(process, 120000) != 0:
                return 17
            return win32process.GetExitCodeProcess(process)
        finally:
            process.Close()
    except (pywintypes.error, OSError) as ex:
        return 1223 if getattr(ex, "winerror", None) == 1223 else 19
    except Exception:
        return 20
    finally:
        pythoncom.CoUninitialize()


def service_pid():
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        svc = win32service.OpenService(scm, NAME, win32service.SERVICE_QUERY_STATUS)
        try:
            s = win32service.QueryServiceStatusEx(svc)
            if s["CurrentState"] != win32service.SERVICE_RUNNING or s["ServiceType"] != 16 or s["ProcessId"] <= 4:
                raise ValueError("SERVICE")
            return s["ProcessId"]
        finally:
            win32service.CloseServiceHandle(svc)
    finally:
        win32service.CloseServiceHandle(scm)


def _io(pipe, data, deadline):
    wait = pywintypes.OVERLAPPED()
    wait.hEvent = win32event.CreateEvent(None, True, False, None)
    try:
        if data is None:
            _, buf = win32file.ReadFile(pipe, win32file.AllocateReadBuffer(1024), wait)
        else:
            win32file.WriteFile(pipe, data, wait)
        if win32event.WaitForSingleObject(wait.hEvent, max(0, int(1000 * (deadline - time.monotonic())))) != 0:
            win32file.CancelIo(pipe)
            try:
                win32file.GetOverlappedResult(pipe, wait, True)
            except pywintypes.error:
                pass
            raise TimeoutError("PIPE")
        n = win32file.GetOverlappedResult(pipe, wait, False)
        if data is None:
            return bytes(buf[:n])
        if n != len(data):
            raise OSError("SHORT_WRITE")
    finally:
        wait.hEvent.Close()


def exchange(data, *, name=PIPE, server=service_pid):
    """Never send a pulse until SCM and the local kernel agree about the server."""
    expected = server()
    deadline = time.monotonic() + 1.5
    win32pipe.WaitNamedPipe(name, 250)
    # Overlapped, SECURITY_SQOS_PRESENT and SECURITY_IDENTIFICATION.
    # Request data I/O only. GENERIC_WRITE also asks for pipe-instance creation.
    pipe = win32file.CreateFile(name, 0x00100003, 0,
                                None, win32con.OPEN_EXISTING, 0x40000000 | 0x100000 | 0x10000, None)
    try:
        if win32pipe.GetNamedPipeServerProcessId(pipe) != expected or server() != expected:
            raise ValueError("SERVER")
        _io(pipe, data, deadline)
        result = _io(pipe, None, deadline)
        _io(pipe, b"\x06", deadline)
        if not result or server() != expected or time.monotonic() >= deadline:
            raise ValueError("STALE")
        return result.decode("ascii")
    finally:
        pipe.Close()


def decode(text, sent, until, now):
    v, state, count, desktop, active, paths, expiry, rejected = text.split("|")
    if v != "1" or state not in OUTCOMES or active not in ("0", "1") or not 0 <= now - sent <= 1800:
        raise ValueError("REPLY")
    if any(not re.fullmatch(r"[0-9]{1,16}", item, re.ASCII) for item in (count, desktop, expiry, rejected)):
        raise ValueError("FORMAT")
    count, desktop, expiry, rejected = map(int, (count, desktop, expiry, rejected))
    cli = paths.split(",") if paths else []
    if (not 0 <= desktop <= count <= 256 or len(cli) > min(3, count)
            or len(set(cli)) != len(cli) or any(not TOKEN.fullmatch(item) for item in cli)):
        raise ValueError("SCOPE")
    if state == "OPEN":
        if not count or rejected or not (now < expiry == until <= sent + 4000):
            raise ValueError("LEASE")
    elif expiry or (state == "CLOSED" and (not count or rejected)):
        raise ValueError("STATE")
    return dict(state=state, count=count, desktop=desktop, active=active == "1",
                cli=cli, rejected=rejected, left=(expiry - now) / 1000 if expiry else 0)


def pulse(key, port, pid, started, deadline, *, send=exchange):
    sent = SYSTEM_TICK()
    left = int(1000 * (deadline - time.monotonic()))
    expiry = sent + min(4000, left) if left > 150 else 0
    if not TOKEN.fullmatch(key) or not 0 < port < 65536:
        raise ValueError("BINDING")
    # Proxy start time in FILETIME milliseconds, not the sender's wall clock.
    stamp = round(started * 1000 + 11644473600000) if started else 0
    raw = f"1|{key}|{port}|{pid}|{stamp}|{sent}|{expiry}".encode("ascii")
    return decode(send(raw), sent, expiry, SYSTEM_TICK())
