"""Optional evidence. Nothing here initiates a network request."""
from __future__ import annotations
import datetime, hashlib, ipaddress, time, winreg, os, functools, stat, re
from pathlib import Path
import contract, ledger, localdata as ld, limits

FLAGS={"is_vpn":"VPN","is_proxy":"代理","is_tor":"Tor","is_datacenter":"机房","is_mobile":"移动网络"}
MAXDB=100*1024*1024
def decode_reputation(text,expected):
    data=contract.strict_json(text)
    if not isinstance(data,dict) or type(data.get("ip")) is not str or '%' in data['ip']:
        raise ValueError("FORMAT")
    if ipaddress.ip_address(data["ip"])!=ipaddress.ip_address(expected):
        return {"kind":"OTHER_EXIT"}
    risk=data.get("risk")
    if not isinstance(risk,dict): risk={}
    flags={k:risk[k] if type(risk.get(k)) is bool else None for k in FLAGS}
    return dict(kind="OK",flags=flags)

def save_extra(db,name,data):
    if data is None:
        db.execute("DELETE FROM extra_state WHERE name=?",(name,))
    else:
        db.execute("INSERT OR REPLACE INTO extra_state VALUES(?,?)",(name,ld.protect(ld.canonical(data))))

def read_extra(db,name):
    row=db.execute("SELECT payload FROM extra_state WHERE name=?",(name,)).fetchone()
    if row:
        return contract.strict_json(ld.reveal(row[0]).decode())

def reputation_result(db,pin,sample,at):
    with ledger.write_tx(db):
        row=db.execute("SELECT revision,ip_key,route_key FROM baseline WHERE retired_ms IS NULL").fetchone()
        reserved=db.execute("SELECT bucket FROM request_budget WHERE request_id=?",(sample['request_id'],)).fetchone()
        if not row or tuple(row)!=(pin["rev"],pin["key"],pin["route"]) or not reserved or reserved[0]!="REPUTATION":
            raise ValueError("CONFIG_BINDING")
        limits.apply(db,sample,at)
        item=dict(at=at,revision=pin["rev"],kind=sample["kind"],flags=sample.get("flags",{}))
        save_extra(db,"reputation",item)
    return item

def reputation_info(cfg,pin,item,at):
    if not cfg["extras"]["reputation"]: return dict(status="OFF",text="未开启 · 只在你选择后查询")
    if not item or not pin or item["revision"]!=pin["rev"]:return dict(status="WAIT",text="等待本次线路核验")
    when=item["at"]
    if not 0<=at-when<ledger.DAY_MS: return dict(status="EXPIRED",text="已过期 · 等待更新")
    if item["kind"]=="OTHER_EXIT":return dict(status="OTHER_EXIT",text="查询走了另一出口 · 已弃用该结果",at=when)
    if item["kind"]!="OK":return dict(status=item["kind"],at=when,text="本次未核实 · 不影响公共出口")
    labels=[]
    for k,name in FLAGS.items():
        flag=item['flags'].get(k)
        labels.append(name+" "+("有标记" if flag is True else "未命中" if flag is False else "未核实"))
    return dict(status="OK",text="  ·  ".join(labels)+"  ·  滥用记录未核实",at=when,
                flagged=any(item['flags'].get(k) is True for k in FLAGS if k!="is_mobile"))

def local_file(name):
    import ctypes
    p=Path(name)
    if not re.fullmatch(r"[A-Za-z]:",p.drive) or not p.is_absolute() or ':' in str(p)[2:]:
        raise ValueError("LOCAL_FILE")
    if ctypes.windll.kernel32.GetDriveTypeW(p.anchor)!=3:
        raise ValueError("LOCAL_FILE")
    for a in reversed([p,*p.parents]):
        if a.stat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:raise ValueError("LOCAL_FILE")
    if not p.is_file():raise ValueError("LOCAL_FILE")
    return p

@functools.lru_cache(8)
def _lookup(filename,mtime,size,stamp,ip,builtin):
    import maxminddb
    if not 8192<=size<=MAXDB:raise ValueError("MMDB_SIZE")
    if builtin and hashlib.sha256(ld.filebytes(filename,MAXDB)).hexdigest()!=contract.REGIONS["sha"]:
        raise ValueError("MMDB_HASH")
    # Pure-Python decoder for imported third-party data, read-only.
    with maxminddb.open_database(str(filename),mode=maxminddb.MODE_MEMORY) as db:
        meta=db.metadata()
        if meta.database_type not in {"DBIP-Country-Lite","GeoLite2-Country","GeoIP2-Country"} or not meta.build_epoch:
            raise ValueError("MMDB_TYPE")
        row=db.get(ip)
        cc=(row or {}).get("country",{}).get("iso_code")
        if cc is not None: contract.check_country(cc)
        return meta.database_type,int(meta.build_epoch),cc

def offline(cfg,ip,filename=None,now=None):
    if not ip: return dict(status="WAIT",text="确认出口后自动对照")
    mode=cfg["extras"]["db_mode"]
    if mode=="disabled":return dict(status="OFF",text="已停用")
    try:
        builtin=mode=="builtin"
        path=local_file(ld.ASSET/"country.mmdb" if builtin else filename)
        stat_=path.stat()
        origin,epoch,cc=_lookup(path,stat_.st_mtime_ns,stat_.st_size,stat_.st_ino,ip,builtin)
        date=datetime.datetime.fromtimestamp(epoch,datetime.timezone.utc).strftime("%Y-%m-%d")
        age=((time.time() if now is None else now)-epoch)
        if age < -300:raise ValueError("MMDB_DATE")
        status="EXPIRED" if age>30*86400 else "EMPTY" if not cc else "MATCH" if cc==cfg["network"]["country"] else "DRIFT"
        label=("已过期，请更新" if status=="EXPIRED" else "未收录" if not cc else contract.COUNTRIES[cc]+" "+cc)
        return dict(status=status,country=cc,date=date,origin=origin,text=label+" · "+origin+" · "+date)
    except Exception:
        return dict(status="ERROR",text="库不可用 · 可在设置重新选择，不影响两家核验")

def zone_hint(cc,zone=None):
    try:
        if not zone:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation") as key:
                zone=winreg.QueryValueEx(key,'TimeZoneKeyName')[0]
        group=contract.REGIONS["zones"].get(zone)
        if not group or not cc:return "暂时无法对照"
        return "与目标地区常用时区相符" if cc in group else "与目标常用时区不同 · 旅行或异地工作无需改动"
    except OSError:return "暂时无法对照"

def audit_metadata(db,local,key,offline):
    with ledger.write_tx(db):
        state=read_extra(db,"db_drift") or {}
        if offline["status"]=="DRIFT":
            state=dict(key=key,from_date=offline["date"],origin=offline["origin"])
            save_extra(db,"db_drift",state)
        elif state.get("key")==key and offline["status"]=="MATCH" and offline["date"]>=state["from_date"]:
            save_extra(db,"db_drift",None)
            state={}
        return state.get("key")==key
