"""Optional per-user integrations. Never launch a proxy as a side effect of saving options."""
from __future__ import annotations
import ctypes as c, os, sys, subprocess, uuid, winreg
from pathlib import Path
import psutil, pythoncom
from win32com.shell import shell, shellcon
import discovery, pathlinks, localdata as ld

class FileInfo(c.Structure):
    _fields_=[('size',c.c_uint),('path',c.c_wchar_p),('handle',c.c_void_p),('known',c.c_void_p)]

class VerifyData(c.Structure):
    _fields_=[('size',c.c_uint),('callback',c.c_void_p),('client',c.c_void_p),('ui',c.c_uint),('revoke',c.c_uint),
              ('kind',c.c_uint),('file',c.POINTER(FileInfo)),('action',c.c_uint),('state',c.c_void_p),('url',c.c_wchar_p),
              ('flags',c.c_uint),('context',c.c_uint),('sig',c.c_void_p)]

def signed(path):
    # Embedded Windows signature, cache only. No URL retrieval during local checks.
    data=FileInfo(c.sizeof(FileInfo),str(path),None,None)
    op=(c.c_ubyte*16).from_buffer_copy(uuid.UUID('00AAC56B-CD44-11d0-8CC2-00C04FC295EE').bytes_le)
    trust=VerifyData(c.sizeof(VerifyData),None,None,2,0,1,c.pointer(data),0,None,None,0x1000,0,None)
    return c.windll.wintrust.WinVerifyTrust(c.c_void_p(-1),c.byref(op),c.byref(trust))==0

def running(name,expected=None):
    for p in psutil.process_iter(['name']):
        if (p.info['name'] or '').casefold()!=name:continue
        if expected is None:return True
        try:
            if Path(p.exe())==Path(expected) and p.is_running():return True
        except psutil.Error:continue
    return False

def launcher(path, *, initial):
    info=discovery.verified_image(path,discovery.LAUNCHERS)
    p=Path(info["path"])
    if not signed(p) or initial and not running(p.name.casefold(),p):
        raise ValueError("LAUNCHER_UNVERIFIED")
    return info

def registered(name):
    # A pre-existing startup entry wins, including a disabled or ambiguous match.
    for hive in (winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE):
        for leaf in ("Run","RunOnce"):
            for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
                try:
                    with winreg.OpenKey(hive,r"Software\Microsoft\Windows\CurrentVersion"+"\\"+leaf,0,winreg.KEY_READ|view) as k:
                        for n in range(winreg.QueryInfoKey(k)[1]):
                            key,val,_=winreg.EnumValue(k,n)
                            if name in (str(key)+" "+str(val)).casefold():return True
                except FileNotFoundError:continue
    pythoncom.CoInitialize()
    try:
        for directory in (ld.START.parent,Path(shell.SHGetFolderPath(0,shellcon.CSIDL_COMMON_STARTUP,0,0))):
            if not directory.is_dir():continue
            for p in directory.iterdir():
                if name in p.name.casefold():return True
                if p.suffix.casefold()!='.lnk':continue
                ln=pythoncom.CoCreateInstance(shell.CLSID_ShellLink,None,pythoncom.CLSCTX_INPROC_SERVER,shell.IID_IShellLink)
                ln.QueryInterface(pythoncom.IID_IPersistFile).Load(str(p))
                if name in (ln.GetPath(shell.SLGP_RAWPATH)[0]+" "+ln.GetArguments()).casefold():return True
    finally:pythoncom.CoUninitialize()
    return False

def start_once(item):
    p=Path(item['path'])
    key=p.name.casefold()
    if key not in discovery.LAUNCHERS or running(key) or registered(p.stem.casefold()):
        return "已运行或已有启动项，沿用原设置"
    if launcher(p,initial=False)!=item or running(key):
        return "代理版本或运行状态改变，请重新选择"
    # Do not elevate the client, nor pass any of our switches or profiles to it.
    if c.windll.shell32.IsUserAnAdmin():
        return "当前进程权限较高，请沿用代理自己的自启动"
    subprocess.Popen([str(p)],executable=str(p),cwd=str(p.parent),shell=False,close_fds=True)
    return "已请求启动一次，等待代理就绪"

def init(engine,receipt):
    engine.proxy_note=""
    engine.path_owned=False
    if engine.host.names!='production' or not getattr(sys,"frozen",False) or engine.root!=ld.HOME:return
    try:engine.path_owned=bool(pathlinks.read(engine.root))
    except Exception:engine.emit("message",text="终端入口记录无法核实，保留原 PATH。")
    if engine.autostart_done:return
    engine.autostart_done=True
    if not (engine.pin and engine.cfg["extras"]["proxy_autostart"] and receipt and '--tray' in sys.argv[1:]):return
    try:engine.proxy_note=start_once(receipt)
    except Exception:engine.proxy_note="代理身份或启动项无法核实，请手动打开代理"

def apply(engine,a):
    if engine.host.names!="production" or not getattr(sys,"frozen",False) or engine.root!=ld.HOME:return
    enabled=engine.cfg["extras"]["terminal"]
    try:
        pathlinks.terminal_shortcut(enabled)
    except Exception:engine.emit("message",text="未改动同名快捷方式。仍可在设置中打开检查终端。")
    if a.get("path_confirm") is not True or type(a.get("path"))!=bool:return
    try:
        changed=pathlinks.set_owned(engine.root,str(pathlinks.command().parent),a["path"],terminal=enabled,confirmed=True)
        engine.path_owned=bool(pathlinks.read(engine.root))
        engine.emit("message",text={"ADDED":"已加入用户 PATH，请完全退出并重开终端。",
        "EXISTS":"已存在等效条目，保留原 PATH。","REMOVED":"已移除本程序添加的条目。","UNOWNED":"没有本程序添加的 PATH 条目。",
        "OWNED":"本程序已加入用户 PATH。"}[changed])
    except Exception:engine.emit("message",text="无法安全更新用户 PATH，请使用「打开检查终端」并检查安装目录。")

def removal_receipt(root):
    if not getattr(sys,"frozen",False) or root!=ld.HOME:return
    import hashlib, upgrade
    try:
        files={}
        for name in (*upgrade.DATA,"status.json"):
            p=root/name
            if p.exists():
                if p.resolve()!=p or p.stat().st_file_attributes&0x400:return
                with p.open("rb") as f:files[name]=hashlib.file_digest(f,"sha256").hexdigest()
        ld.atomic(root/"uninstall-receipt.bin",ld.protect(ld.canonical(dict(version=ld.VERSION,hash=files))))
    except Exception:pass
