"""One user-initiated pair before a baseline exists. No direct transports."""
from __future__ import annotations
import copy, secrets, threading, time
from urllib.parse import urlsplit
import contract, discovery, guard, localcheck, localdata as ld, sources, ledger, limits, enrichment

def disallow(why):
    raise ValueError(why)

def reserve_preview(db,source,request_id,cfg,at,trial=False):
    bucket=sources.BUCKET[source]
    if bucket not in ("CF","IPINFO"):disallow("INVALID")
    with ledger.write_tx(db):
        s=limits.check(db,bucket,at,cfg,manual=trial)
        if not s["allowed"] or s["clock"] or (not trial and s["blocked"]):
            disallow("COOLDOWN")
        db.execute("UPDATE source_limit SET last_attempt_ms=?,min_gap_seconds=? WHERE bucket=?",(at,cfg["sources"]["manual_min_s"],bucket))
        db.execute("INSERT INTO request_budget VALUES(?,?,?)",(request_id,bucket,at))

def consume(db,sample,stale):
    with ledger.write_tx(db):
        limits.apply(db,sample,ld.now(),stale=stale)

def inspect(item,local,host,cfg):
    if item["guarded"]:
        g=host.read()
        net=host.inspect(g["cfg"],local.digest,full=True)
        if g.get("report")!="REPORTED" or g.get("identity")!="verified" or not g.get("stable") or g.get("expires",0)<=time.monotonic() or not guard.approved(g["cfg"]):
            disallow("GUARD")
        if item["protocol"]!="http" or net.get("port")!=item["port"]:disallow("GUARD")
        if host.names=="production":discovery.guarded_details(net,cfg)
    else:
        g=dict(stable=True,cfg={},instances=[])
        net=host.general(item["url"],local.digest,full=True,lite=cfg["sources"]["ipinfo_plan"]=="lite")
    if net.get("status")!="OK" or not net.get("topology") or not net.get("route"):
        disallow("LISTENER")
    if host.names=="production":
        active=discovery.listeners(item["port"])
        if not active or any(item[key]!=active[0][key] for key in ("image","pid","start")):disallow("LISTENER")
        if not item["guarded"] and discovery.guarded():disallow("GUARD")
    return net,g

def scope(net,g):
    return (net.get("topology"),net.get("route"),net.get("settings"),g.get("instances"),ld.canonical(net.get("audit",{})))

def preview(item,cfg,epoch,local,host,db,cancel,*,confirmed=False,trial=False,deadlines=None):
    if confirmed is not True or item["protocol"] not in ("http","socks5h") or item["url"]!=f'{item["protocol"]}://127.0.0.1:{item["port"]}':
        disallow("CONSENT")
    if cfg["profile"]=="guarded" and not item["guarded"]:disallow("GUARD")
    if cancel.is_set():disallow("STALE_APPROVAL")
    net,g=inspect(item,local,host,cfg)
    original=scope(net,g)
    src=cfg["sources"]
    sites=sources.targets(cfg)[:2]
    batches=db(limits.overview,ld.now(),cfg)
    for k in ("CF","IPINFO"):
        state=batches[k]
        if state['clock'] or (state['blocked'] and not trial) or state["next"]>ld.now() or (deadlines or {}).get(k,0)>time.monotonic():
            disallow("COOLDOWN")
    batch=secrets.token_bytes(16)
    samples=[]
    token=local.lite_token() if sites[1]=="IPINFO_LITE" else None
    for site in sites:
        if samples and cancel.wait(0.25):disallow("STALE_APPROVAL")
        net,g=inspect(item,local,host,cfg)
        if original!=scope(net,g) or cancel.is_set():disallow("STALE_APPROVAL")
        if urlsplit(sources.URL[site]).hostname in net.get("audit",{}).get("blocked",[]):disallow("SPLIT")
        req=dict(epoch=epoch,request_id=secrets.token_bytes(16),batch=batch,source=site,target=sources.URL[site],trial=trial,protocol=item["protocol"])
        db(reserve_preview,site,req["request_id"],cfg,ld.now(),trial)
        if cancel.is_set():disallow("STALE_APPROVAL")
        out=host.send(req,None,item["port"],src["timeout_s"],src["geo_interval_min"],token if site=="IPINFO_LITE" else None,cancel)
        db(consume,out,cancel.is_set())
        if cancel.is_set():disallow("STALE_APPROVAL")
        if out.get("kind")!="OK":disallow(out.get("kind","FORMAT"))
        if not out.get("seen_ip") or not out.get('country'):disallow("FORMAT")
        if out.get("delta") is not None and abs(out['delta'])>30:disallow("CLOCK")
        if out.get("warp") in ("on","plus") or out.get("gateway")=="on":disallow("CHAIN")
        if site.startswith("IPINFO") and cfg["network"]["expected_asn"] and cfg['network']['expected_asn']!=out.get("asn"):
            disallow("ASN")
        samples.append(out)
    a,b=samples
    if not 0<=b["received"]-a["received"]<=90 or a["seen_ip"]!=b["seen_ip"]:disallow("PAIR")
    addr=a["seen_ip"]
    if a["country"]!=b["country"]:disallow("DRIFT")
    country=contract.check_country(a["country"])
    net,g=inspect(item,local,host,cfg)
    if cancel.is_set() or scope(net,g)!=original:disallow("STALE_APPROVAL")
    if item["guarded"] and (addr not in guard.approved(g["cfg"]) or addr!=g.get("seen")):disallow("GUARD_EXIT")
    return dict(stamp=secrets.token_hex(16),samples=samples,country=country,ip=addr,epoch=epoch,scope=original,
                item=item,deadline=b["received"]+300,approved=False,observed=b["captured"])

def confirm(proof,epoch,stamp,expected,host,local,cfg):
    if not proof or proof["approved"] or proof["epoch"]!=epoch or stamp!=proof["stamp"] or time.monotonic()>=proof["deadline"]:
        disallow("STALE_APPROVAL")
    if not expected or expected!=proof["country"]:disallow("COUNTRY")
    net,g=inspect(proof["item"],local,host,cfg)
    if proof["scope"]!=scope(net,g):disallow("STALE_APPROVAL")
    if proof["item"]["guarded"] and (g.get("seen")!=proof["ip"] or proof["ip"] not in guard.approved(g["cfg"])):disallow("GUARD_EXIT")
    proof["approved"]=True
    return net,g

def commit_proof(db,local,cfg,rev,chosen,net,at,proof):
    if not proof["approved"] or proof["ip"]!=chosen or proof["country"]!=cfg["network"]["country"] or proof['scope'][1]!=net["route"] or time.monotonic()>=proof['deadline']:
        disallow("STALE_APPROVAL")
    a,b=proof["samples"]
    if a["batch"]!=b["batch"] or not 0<=b["received"]-a["received"]<=90:disallow("PAIR")
    for sample,src in zip((a,b),sources.targets(cfg)[:2]):
        row=db.execute("SELECT bucket,at_ms FROM request_budget WHERE request_id=?",(sample["request_id"],)).fetchone()
        if not row or row[0]!=sources.BUCKET[src] or row[1]>at or sample["epoch"]!=proof["epoch"] or sample["country"]!=cfg["network"]["country"] or sample["seen_ip"]!=chosen or sample["source"]!=src:disallow("PAIR")
    evidence=[{k:s.get(k) for k in ("source","country","captured","delta","asn","colo","warp","gateway")} for s in (a,b)]
    db.execute("INSERT INTO first_proof VALUES(?,?,?,?,?,?,?)",
        (rev,b['captured'],at,b['batch'],a['request_id'],b['request_id'],ld.protect(ld.canonical(evidence))))

def new_config(cfg,proof,net,options):
    obj=copy.deepcopy(cfg)
    item=proof["item"]
    obj["profile"]="guarded" if item['guarded'] else "general"
    obj["network"].update(proxy_url=item["url"],country=proof["country"],tun_alias=net.get("tun_alias",""),
                         pin_source="guard_confirmed" if item['guarded'] else "pair_confirmed")
    obj["extras"].update(reputation=options.get("reputation") is True,terminal=options.get("terminal") is True,
                        protection=item["guarded"],proxy_autostart=False)
    obj["startup"].update(user_sign_in=options.get("startup") is True,mini_window=options.get("lamp") is True)
    return obj

EXPLAIN={
 "LAUNCHER":"所选程序身份已改变。请先取消代启动，完成绑定后再到设置中选择。",
 "CONSENT":"请先确认要检查的代理和两家查询服务。","PAIR":"两家看到的地址不一致。请检查节点或 IPv4 / IPv6 分流。",
 "DRIFT":"两家显示的国家不同。暂不绑定，请先确认线路。","CLOCK":"电脑时间可能有误。请核对实际时间，然后重试。",
 "CHAIN":"检测到 WARP 或 Gateway，先确认这条线路。","ASN":"当前网络编号与原要求不符，请核对原线路。",
 "GUARD":"等待 Claude 守护和进程身份核验通过，保护保持不变。","GUARD_EXIT":"出口不在守护批准列表内，或两者报告的地址不同。",
 "LISTENER":"没有确认到原代理，打开客户端后重新查找。","SPLIT":"本地规则显示查询会绕开本线路，已停发。",
 "COOLDOWN":"正在等待查询额度，未重复发包。","STALE_APPROVAL":"网络变了或确认已过期，请重新检查。",
 "COUNTRY":"目标国家和当前结果不一致，未保存。","TLS_INVALID":"证书异常。请先检查时间和网络，不要跳过证书验证。"}
