"""Passive Windows listener discovery. Never scan local ports or launch arbitrary listeners."""
from __future__ import annotations
from pathlib import Path
import functools, os, time, re, ipaddress, winreg
import psutil
import audit, guard, localcheck, localdata as ld, routes
from enrichment import local_file
PROXIES={"xray.exe":"Xray","v2rayn.exe":"v2rayN","sing-box.exe":"sing-box","mihomo.exe":"Mihomo",
 "clash.exe":"Clash","clash-meta.exe":"Mihomo","verge-mihomo.exe":"Clash Verge","clash-verge.exe":"Clash Verge",
 "clash-win64.exe":"Clash","clash-core-service.exe":"Clash","hiddify-core.exe":"Hiddify","ss-local.exe":"Shadowsocks",
 "v2ray.exe":"V2Ray","nekobox.exe":"NekoBox","shadowsocks.exe":"Shadowsocks","mihomo-windows-amd64.exe":"Mihomo"}
LAUNCHERS={"v2rayn.exe":"","clash-verge.exe":"","clash for windows.exe":"","nekobox.exe":"","hiddify.exe":""}
@functools.lru_cache(32)
def file_identity(path,mtime,size,ino):
    import hashlib
    if size>512*1024*1024:raise ValueError("SIZE")
    with open(path,"rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def verified_image(path,allowed=None):
    path=local_file(path)
    if path.suffix.casefold()!=".exe" or allowed is not None and path.name.casefold() not in allowed:
        raise ValueError("IMAGE")
    st=path.stat()
    return dict(path=str(path),sha=file_identity(str(path),st.st_mtime_ns,st.st_size,st.st_ino))

def guarded(root=None):
    path=ld.GUARD if root is None else root
    try:
        path.stat()
        return True
    except FileNotFoundError:return False
    except OSError:return True

def system_hint():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,localcheck.INTERNET) as k:
            if winreg.QueryValueEx(k,'ProxyEnable')[0]!=1:return None
            server=winreg.QueryValueEx(k,'ProxyServer')[0]
        m=re.search(r'(?:^|(?:^|;)https?=)(?:http://)?127\.0\.0\.1:(\d{1,5})(?:;|$)',server,re.I)
        return int(m.group(1)) if m else None
    except (TypeError,OSError):return None

def listeners(port=None):
    owners={}
    for con in psutil.net_connections('tcp'):
        if con.status!=psutil.CONN_LISTEN or con.laddr.ip not in ('127.0.0.1','0.0.0.0','::'):continue
        if port and con.laddr.port!=port:continue
        owners.setdefault(con.laddr.port,set()).add(con.pid)
    found=[]
    for n,pids in owners.items():
        if len(pids)!=1 or None in pids:continue
        try:
            pid=next(iter(pids))
            obj=psutil.Process(pid)
            key=obj.name().casefold()
            if key not in PROXIES:continue
            stamp=obj.create_time()
            image=verified_image(obj.exe(),PROXIES)
            if not obj.is_running() or Path(image['path']).name.casefold()!=key:continue
            found.append(dict(label=PROXIES[key],pid=pid,start=stamp,port=n,image=image))
        except (ValueError,OSError,psutil.Error):continue
    return found

def candidates(guarded_mode=None):
    is_guard=guarded() if guarded_mode is None else guarded_mode
    approved_port=0
    if is_guard:approved_port=guard.sample().get("cfg",{}).get("proxyPort",-1)
    system=system_hint()
    rows=[]
    for item in listeners():
        n=item["port"]
        if is_guard and n!=approved_port: continue
        protocols=["http"] if is_guard or n==system else ["http","socks5h"]
        if len(protocols)>1 and (n in (1080,7891) or item["label"]=="Shadowsocks"):
            protocols.reverse()
        for proto in protocols:
            rows.append(dict(item,protocol=proto,url=f"{proto}://127.0.0.1:{n}",system=n==system,guarded=is_guard))
    return sorted(rows,key=lambda r:(not r['system'],r['port'] not in (7890,10808,1080,7891),r['port']))

def redacted(items):
    return [{k:item[k] for k in ('label','port','protocol','system','guarded')} for item in items]

def general(url,digest,prior=None,full=False,lite=False):
    p=int(url.rsplit(':',1)[-1])
    stamp=time.monotonic()
    result=dict(status="UNKNOWN",stamp=stamp,connected=False,system="UNKNOWN",system_display="未核实",
         listener="UNKNOWN",code="NA",port=p,tun=False,tun_alias="",bypass=[],v6="UNKNOWN",url=url,owner_ok=False,audit=audit.unknown())
    try:
        sy,shown,_,exceptions=localcheck.system_config(url)
        result.update(system=sy,system_display=shown,bypass=exceptions)
    except OSError:pass
    try:
        owners=listeners(p)
        if not owners:
            if any(c.status==psutil.CONN_LISTEN and c.laddr.port==p and c.laddr.ip in ("127.0.0.1","0.0.0.0","::") for c in psutil.net_connections("tcp")):
                result.update(status="CHANGED",listener="CHANGED")
            return result
        item=owners[0]
        identity=digest("general4",url,item["image"])
        adapter=""
        active={n for n,s in psutil.net_if_stats().items() if s.isup}
        addrs=psutil.net_if_addrs()
        tun_names=[n for n in active if re.search(r'(tun|mihomo|clash|wintun|sing[-_ ]?box)',n,re.I)]
        if len(tun_names)==1:adapter=tun_names[0]
        networks=sorted((n,a.address.split('%')[0]) for n in active for a in addrs.get(n,[]) if a.family in (2,23))
        table=routes.table()
        top=digest("top4",networks,table,item["pid"],item["start"])
        connected=any(not (a.is_loopback or a.is_link_local or a.is_unspecified) for _,ip in networks if (a:=ipaddress.ip_address(ip)))
        if full or not prior or prior.get("topology")!=top:
            v6,iface=routes.details(table,routes.interface(adapter) if adapter else -1)
        else:v6,iface=prior.get("v6","UNKNOWN"),prior.get("iface","")
        result.update(route=identity,settings=identity,topology=top,owner_ok=True,
                  listener="OK",listener_pid=item["pid"],listener_start=item["start"],owner=item["label"],tun=bool(tun_names),tun_alias=adapter,
                  connected=connected,v6=v6,iface=iface,status="OK" if connected and table is not None else "UNKNOWN",
                  audit=audit.inspect_runtime(item["pid"],p,lite))
    except Exception:
        result["status"]="UNKNOWN"
    return result

def match(pin,net):
    if not pin:return "PENDING","UNKNOWN","UNBOUND"
    if net.get("status")=="CHANGED" or (net.get("route") and net["route"]!=pin["route"]):
        return "OK","CHANGED","PROXY_CHANGE"
    if net.get("status")!="OK" or not net.get("owner_ok"):
        return "OK","UNKNOWN","LOCAL_INCOMPLETE"
    return "OK","OK","OK"

def guarded_details(net,cfg):
    net["audit"]=audit.unknown()
    if net.get("listener")=="OK":
        try:
            rows=listeners(net['port'])
            if rows:
                net.update(owner=rows[0]['label'],listener_pid=rows[0]['pid'])
                net["audit"]=audit.inspect_runtime(rows[0]["pid"],net["port"],cfg["sources"]["ipinfo_plan"]=="lite")
        except Exception: pass
    return net
