"""Never edit PATH unless both current-session consent checks succeeded."""
from __future__ import annotations
import ctypes, os, re, sys, winreg
from pathlib import Path
import localdata as ld
import enrichment

LINK="打开检查终端.lnk"
def command():
    return Path(sys.executable).resolve().parent/"bin"/"ipcheck.exe"

def identity(v):
    return os.path.normcase(os.path.normpath(os.path.expandvars(v.strip().strip('"')))).rstrip("\\")
def add(value,directory):
    if not directory or any(c in directory for c in (';','%','"','\r','\n','\x00')):
        raise ValueError("PATH_INVALID")
    if value is not None and (not isinstance(value,str) or '\x00' in value or value.count('"')%2):
        raise ValueError("PATH_INVALID")
    if value and any(identity(s)==identity(directory) for s in value.split(";") if s.strip()):
        return None
    result=value+";"+directory if value else directory
    if len(result.encode("utf-16-le"))//2>=32766:raise ValueError("PATH_SIZE")
    return result

def subtract(value,directory):
    if value is None:return None
    parts=value.split(";")
    if parts.count(directory)==0:return value
    if parts.count(directory)!=1:raise ValueError("PATH_DUPLICATE")
    parts.remove(directory)
    return ";".join(parts)

class UserPath:
    def get(self):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,"Environment") as key:
                value,kind=winreg.QueryValueEx(key,"Path")
                if kind not in (winreg.REG_SZ,winreg.REG_EXPAND_SZ):raise ValueError("PATH_TYPE")
                return (value,kind)
        except FileNotFoundError:return (None,winreg.REG_EXPAND_SZ)
    def put(self,previous,new):
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,"Environment",0,winreg.KEY_SET_VALUE|winreg.KEY_QUERY_VALUE) as key:
            if self.get()!=previous:raise ValueError("PATH_CHANGED")
            if new is None:
                if previous[0] is not None:winreg.DeleteValue(key,"Path")
            else:winreg.SetValueEx(key,"Path",0,previous[1],new)
        if self.get()[0]!=new:raise ValueError("PATH_CHANGED")
        broadcast()

def broadcast():
    result=ctypes.c_size_t()
    ctypes.windll.user32.SendMessageTimeoutW(0xffff,0x1A,0,ctypes.c_wchar_p("Environment"),0x02,750,ctypes.byref(result))

def marker(root):return root/"ipcheck-path.bin"
def read(root):
    p=marker(root)
    return ld.strict_json(ld.reveal(ld.filebytes(p,16384)).decode("utf8")) if p.exists() else None

def set_owned(root,directory,enabled,*,terminal,confirmed,api=None):
    if confirmed is not True or enabled and terminal is not True:raise ValueError("CONSENT")
    if api is None:
        exe=enrichment.local_file(command())
        expected=ld.LOCAL/"Programs"/"IPHealthMonitor"/ld.VERSION/"bin"
        if directory!=str(expected) or expected!=exe.parent or root!=ld.HOME:raise ValueError("PATH_LOCATION")
        api=UserPath()
    owned=read(root)
    if owned and owned["directory"]!=directory: raise ValueError("PATH_OWNER")
    before=api.get()
    if enabled:
        if owned and directory in (before[0] or "").split(";"):return "OWNED"
        new=add(before[0],directory)
        if new is None:return "EXISTS"
        payload=ld.protect(ld.canonical(dict(directory=directory,created=before[0] is None,kind=before[1])))
        # Receipt is durable before writing. It never records other PATH entries.
        if api.get()!=before:raise ValueError("PATH_CHANGED")
        ld.atomic(marker(root),payload)
        try:api.put(before,new)
        except Exception:
            if api.get()==before:marker(root).unlink(missing_ok=True)
            raise
        return "ADDED"
    if not owned:return "UNOWNED"
    new=subtract(before[0],directory)
    if new!=before[0]:
        if new=="" and owned["created"]:new=None
        api.put(before,new)
    marker(root).unlink()
    return "REMOVED"

def terminal_shortcut(enable):
    if not getattr(sys,"frozen",False):return
    tool=command()
    return ld.shortcut(ld.MENU.with_name(LINK),tool,"create" if enable else "remove",tray=False,args_custom="--terminal")
