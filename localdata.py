"""Current-user storage, bounded shared file reads and owned Windows shortcuts."""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import tempfile
import time
import winreg
from pathlib import Path

import pythoncom
import win32api
import win32con
import win32crypt
import win32file
import win32security
from contract import strict_json, validate_config
from win32com.shell import shell, shellcon


def folder(ident):
    return Path(shell.SHGetFolderPath(0, ident, 0, 0))


ASSET = Path(__file__).resolve().parent
LOCAL = folder(shellcon.CSIDL_LOCAL_APPDATA)
HOME = LOCAL / "IPHealthMonitor"
GUARD = folder(shellcon.CSIDL_PROGRAM_FILES) / "ClaudeNetworkGuard"
MANAGED = folder(shellcon.CSIDL_PROGRAM_FILES) / "ClaudeCode" / "managed-settings.json"
USERSET = folder(shellcon.CSIDL_PROFILE) / ".claude" / "settings.json"
START = folder(shellcon.CSIDL_STARTUP) / "IP 健康监测.lnk"
MENU = folder(shellcon.CSIDL_PROGRAMS) / "IP 健康监测.lnk"
TITLE = "IP 健康监测"
VERSION = "4.0.0-rc3"
OWNED = "IPHealthMonitor.31.CurrentUser"
MAXFILE = 1024 * 1024


def now():
    return time.time_ns() // 1_000_000


def clock_info():
    """Read a coarse configuration hint only. Do not infer synchronization success."""
    import psutil

    def reg(path, item):
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\" + path) as key:
            return winreg.QueryValueEx(key, item)[0]

    result = {"mode": "unknown", "pacific": False}
    try:
        result["pacific"] = (
            reg("Control\\TimeZoneInformation", "TimeZoneKeyName") == "Pacific Standard Time"
        )
        mode = reg("Services\\W32Time\\Parameters", "Type")
        if mode == "NoSync" or reg("Services\\W32Time", "Start") == 4:
            result["mode"] = "disabled"
        elif mode in ("NTP", "NT5DS", "AllSync"):
            result["mode"] = (
                "on" if psutil.win_service_get("W32Time").status() == "running" else "off"
            )
    except Exception:
        pass
    return result


def layout_value(v):
    if not isinstance(v, dict):
        raise ValueError("POSITION")
    if any(type(v.get(k)) is not int or abs(v[k]) > 262144 for k in ("x", "y")):
        raise ValueError("POSITION")
    return dict(x=v["x"], y=v["y"], tiny=v.get("tiny") is True)


def read_layout(root):
    try:
        return layout_value(read_json(root / "lamp.json"))
    except Exception:
        return None


def save_layout(root, pos):
    v = layout_value(pos)
    path = root / "lamp.json"
    if path.exists() and path.stat().st_file_attributes & win32con.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("POSITION")
    atomic(path, canonical(v))
    return v


def filebytes(path, cap=MAXFILE):
    if Path(path).stat().st_file_attributes & win32con.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("UNSAFE_PATH")
    h = win32file.CreateFile(
        str(path), win32con.GENERIC_READ, 7, None, win32con.OPEN_EXISTING, 0x00200000, None
    )  # FILE_FLAG_OPEN_REPARSE_POINT
    try:
        n = win32file.GetFileSize(h)
        if n > cap or n < 1:
            raise ValueError("FILE_SIZE")
        _, payload = win32file.ReadFile(h, n + 1)
        if len(payload) != n:
            raise ValueError("FILE_MUTATED")
        return bytes(payload)
    finally:
        h.Close()


def read_json(path):
    val = strict_json(filebytes(path).decode("utf-8-sig"))
    if type(val) is not dict:
        raise ValueError("JSON_SHAPE")
    return val


def atomic(path, payload):
    path = Path(path)
    h, name = tempfile.mkstemp(dir=path.parent, prefix=".ipg-", suffix=".tmp")
    try:
        with os.fdopen(h, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def canonical(obj):
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def protect(data):
    return win32crypt.CryptProtectData(data, None, None, None, None, 1)


def reveal(blob):
    return win32crypt.CryptUnprotectData(blob, None, None, None, 1)[1]


def masked(addr):
    a = ipaddress.ip_address(addr)
    return (
        str(a).rsplit(".", 1)[0] + ".*"
        if a.version == 4
        else str(ipaddress.ip_network((a, 48), strict=False))
    )


def fingerprint(secret, *parts):
    return hmac.digest(secret, canonical(parts), "sha256")


def alias():
    return "IP-" + secrets.token_hex(4)[:7].upper()


def user_sid():
    t = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        return win32security.GetTokenInformation(t, win32security.TokenUser)[0]
    finally:
        t.Close()


def user_dir(root):
    root = Path(root)
    root.mkdir(exist_ok=True, parents=True)
    if root.stat().st_file_attributes & win32con.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("UNSAFE_HOME")
    acl = win32security.ACL()
    acl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION,
        win32con.OBJECT_INHERIT_ACE | win32con.CONTAINER_INHERIT_ACE,
        0x1F01FF,
        user_sid(),
    )  # FILE_ALL_ACCESS
    win32security.SetNamedSecurityInfo(
        str(root),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        acl,
        None,
    )
    return root


class LocalStore:
    def __init__(self, root=HOME):
        self.root = user_dir(root)
        self.db = self.root / "observations.db"
        self.config = self.root / "settings.json"
        self.vault = self.root / "identity.bin"
        self.status = self.root / "status.json"
        self.schema = read_json(ASSET / "config.schema.json")
        self.ddl = (ASSET / "schema.sql").read_text("utf-8")
        for path in [self.db, self.vault, self.config]:
            if path.exists() and path.stat().st_file_attributes & win32con.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("UNSAFE_HOME")
        if not self.vault.exists():
            if self.db.exists() or self.config.exists():
                raise ValueError("KEY_MISSING")
            atomic(self.vault, protect(secrets.token_bytes(32)))
        self.secret = reveal(filebytes(self.vault, 4096))
        if len(self.secret) != 32:
            raise ValueError("KEY_INVALID")
        from upgrade import ensure_current
        ensure_current(self)
        if not self.db.exists() and self.config.exists():
            raise ValueError("DATABASE_MISSING")

    def digest(self, *parts):
        return fingerprint(self.secret, *parts)

    def verify_config(self, obj):
        validate_config(obj, self.schema)
        if any(
            re.fullmatch(r"[A-Za-z0-9一-鿿][A-Za-z0-9一-鿿 _-]{0,31}", s["label"]) is None
            for s in obj["manual_sites"]
        ):
            raise ValueError("SITE_FIELD")
        return obj

    def settings(self):
        return self.verify_config(
            read_json(self.config if self.config.exists() else ASSET / "config.json")
        )

    def save_config(self, cfg):
        atomic(self.config, canonical(self.verify_config(cfg)))

    def lite_token(self):
        token = reveal(filebytes(self.root / "lite.bin", 8192)).decode("ascii")
        return self.check_token(token)

    @staticmethod
    def check_token(token):
        if not re.fullmatch(r"[A-Za-z0-9._~-]{6,256}", token):
            raise ValueError("TOKEN")
        return token

    def save_token(self, token):
        atomic(self.root / "lite.bin", protect(self.check_token(token).encode("ascii")))


def shortcut(path, exe, mode="check", tray=True,args_custom=None):
    """Only change or delete a shortcut carrying our own mark AND our exact target."""
    path, exe = Path(path).absolute(), Path(exe).resolve(strict=True)
    if not exe.is_file() or exe.suffix.lower() != ".exe":
        raise ValueError("EXE")
    pythoncom.CoInitialize()
    try:
        ln = pythoncom.CoCreateInstance(
            shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink
        )
        file = ln.QueryInterface(pythoncom.IID_IPersistFile)
        args = args_custom if args_custom is not None else ("--tray" if tray else "")
        if path.exists():
            if path.stat().st_file_attributes & win32con.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("FOREIGN_LINK")
            file.Load(str(path))
            target = Path(ln.GetPath(shell.SLGP_RAWPATH)[0])
            if ln.GetDescription() != OWNED or target != exe or ln.GetArguments() != args:
                raise ValueError("FOREIGN_LINK")
            if mode == "remove":
                path.unlink()
                return False
            return True
        if mode != "create":
            return False
        ln.SetPath(str(exe))
        ln.SetArguments(args)
        ln.SetWorkingDirectory(str(exe.parent))
        ln.SetIconLocation(str(exe), 0)
        ln.SetDescription(OWNED)
        ln.SetShowCmd(win32con.SW_SHOWNORMAL)
        file.Save(str(path), 1)
        return True
    finally:
        pythoncom.CoUninitialize()


def set_startup(enabled):
    if not getattr(sys, "frozen", False):
        return False
    return shortcut(START, sys.executable, "create" if enabled else "remove")
