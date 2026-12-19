"""Offline, conservative first-match analysis. No DNS, no PAC and no control socket."""
from __future__ import annotations
import re
from pathlib import Path
import psutil
import localdata as ld

HOSTS={
 "PAYPAL":("paypal.com","www.paypal.com"),
 "CLAUDE_WEB":("claude.ai","www.claude.ai"),
 "CLAUDE_CODE":("claude.ai","api.anthropic.com","console.anthropic.com","platform.claude.com"),
 "CHATGPT":("chatgpt.com","api.openai.com","auth.openai.com"),
 "CODEX_CLI":("chatgpt.com","api.openai.com"),
 "GEMINI":("gemini.google.com","accounts.google.com"),
 "GOOGLE":("www.google.com","www.youtube.com","accounts.google.com")
}
HARD=frozenset(('DIRECT','DENY','OTHER'))
NAMES=dict(PROXY="规则指向同一代理",DIRECT="规则明确直连",DENY="规则明确拒绝",OTHER="规则指向另一线路",
           UNKNOWN="分流未完全核实",BYPASS="命中代理例外")
def seq(x):return x if isinstance(x,list) else [x]
def one_of(values,fn):
    a=[fn(item) for item in seq(values)]
    return True if True in a else None if None in a or not a else False
def norm(domain):
    return domain.rstrip(".").casefold().encode("idna").decode("ascii")
def suffix(host,d):
    d=norm(d.lstrip("."))
    return host==d or host.endswith("."+d)
def xr_domain(item,host):
    if not isinstance(item,str):return None
    prefix,sep,d=item.partition(":")
    if not sep:return item.casefold() in host
    if prefix=="full":return host==norm(d)
    if prefix=="domain":return suffix(host,d)
    if prefix=="keyword":return d.casefold() in host
    return None

def https_port(rule,xr):
    """Check a destination, never a source or a local listener. HTTPS/TCP 443 only."""
    ranges=[]
    def parse(item,delimiter):
        if type(item) is not str or len(item)>12:return None
        if delimiter=="-" and not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?",item):return None
        if delimiter==":" and not re.fullmatch(r"[0-9]{0,5}:[0-9]{0,5}",item):return None
        a,sep,b=item.partition(delimiter)
        if sep and not a and not b:return None
        lo=int(a) if a else 1
        hi=(int(b) if b else 65535) if sep else lo
        return (lo,hi) if 1<=lo<=hi<=65535 else None
    if xr:
        p=rule["port"]
        if type(p) not in (int,str) or len(str(p))>4096:return None
        ranges=[parse(x.strip(),"-") for x in str(p).split(",")]
    else:
        if "port" in rule:
            for p in seq(rule["port"]):
                if type(p) is not int or not 1<=p<=65535:return None
                ranges.append((p,p))
        if "port_range" in rule:
            ranges.extend(parse(p,":") for p in seq(rule["port_range"]))
    if not ranges or None in ranges:return None
    return any(lo<=443<=hi for lo,hi in ranges)

def https_network(value,xr):
    options=value.split(",") if xr and type(value) is str else seq(value)
    if not options or any(v not in ("tcp","udp") for v in options):return None
    return "tcp" in options

def process_condition(v,expected,xr):
    if not isinstance(v,str) or not v or any(z in v for z in ('/','\\',':','*','?')):return None
    if xr:
        # Xray compares local process names without the Windows suffix. Avoid false
        # all-clear on a variant spelling or a different implementation's casing.
        a,b=v.removesuffix(".exe"),expected.removesuffix(".exe")
    else:a,b=v,expected
    if a==b:return True
    if a.casefold()==b.casefold():return None
    return False

def match(rule,host,engine,process=None,inbound=None):
    host=norm(host)
    if engine not in ("xray","sing-box") or not isinstance(rule,dict):return None
    xr=engine=="xray"
    if xr and rule.get('type','field')!='field':return None
    if not xr and (rule.get("type","default")!="default" or rule.get("invert")):return None
    known={"type","outboundTag","ruleTag"} if xr else {"type","action","outbound","invert"}
    verdicts=[]
    domains=[]
    if "domain" in rule:
        known.add('domain')
        domains.append(one_of(rule["domain"],lambda d:xr_domain(d,host) if xr else norm(d)==host))
    if not xr and "domain_suffix" in rule:
        known.add("domain_suffix")
        domains.append(one_of(rule["domain_suffix"],lambda d:suffix(host,d)))
    if domains:verdicts.append(one_of(domains,lambda v:v))
    if "port" in rule or not xr and "port_range" in rule:
        known.add("port")
        if not xr:known.add("port_range")
        verdicts.append(https_port(rule,xr))
    if "network" in rule:
        known.add("network")
        verdicts.append(https_network(rule["network"],xr))
    incoming="inboundTag" if xr else "inbound"
    if incoming in rule:
        known.add(incoming)
        verdicts.append(None if not inbound else one_of(rule[incoming],lambda v:
                v==inbound if isinstance(v,str) and v else None))
    caller="process" if xr else "process_name"
    if caller in rule:
        known.add(caller)
        verdicts.append(None if not process else one_of(rule[caller],lambda v:process_condition(v,process,xr)))
    # A predicate that depends on DNS, port ranges, transport, a geosite,
    # a remote list or other unsupported input may win before the next rule.
    # Conservative for profiles where an unknown predicate could join the domain group by OR.
    if set(rule)-known or (xr and not verdicts):return None
    if False in verdicts:return False
    if None in verdicts:return None
    return True

def route_for(config,host,engine,process=None,inbound=None):
    try:
        xr=engine=="xray"
        if engine not in ("xray","sing-box"):return "UNKNOWN",0,None
        route=config.get("routing" if xr else "route",{})
        if xr and route.get("script"):return "UNKNOWN",0,None
        rules=route.get("rules",[])
        outs=config.get("outbounds",[])
        if not isinstance(outs,list) or len(outs)>1000 or not isinstance(rules,list) or len(rules)>10000:
            return "UNKNOWN",0,None
        tags={o.get('tag'):o for o in outs}
        if len(tags)!=len(outs):return "UNKNOWN",0,None
        idx=0
        tag=route.get("final") if not xr else None
        if not tag and outs:tag=outs[0].get("tag")
        for i,rule in enumerate(rules,1):
            r=match(rule,host,engine,process,inbound)
            if r is None:return "UNKNOWN",i,None
            if not r:continue
            idx=i
            if not xr:
                action=rule.get("action","route")
                if action=="reject":return "DENY",idx,None
                if action!="route":return "UNKNOWN",idx,None
            tag=rule.get("outboundTag" if xr else "outbound")
            break
        if not tag or tag not in tags:return "UNKNOWN",idx,None
        out=tags[tag]
        if any(k in out for k in ("detour","proxySettings","outbounds","chain")):return "UNKNOWN",idx,None
        kind=out.get("protocol" if xr else "type")
        if kind in ("direct","freedom"):return "DIRECT",idx,None
        if kind in ("blackhole","block","reject"):return "DENY",idx,None
        if kind in ("socks","http","vless","vmess","shadowsocks","trojan","wireguard","hysteria2","tuic","anytls"):
            return "TUNNEL",idx,tag
    except (ValueError,AttributeError,TypeError,KeyError,UnicodeError):pass
    return "UNKNOWN",0,None

def classify(config,engine,inbound=None,lite=False):
    public=("www.cloudflare.com","api.ipinfo.io" if lite else "ipinfo.io")
    ref=[route_for(config,h,engine,"IPHealthMonitor.exe",inbound) for h in public]
    actual=ref[0][2] if ref[0][2] and ref[0][2]==ref[1][2] else None
    result={}
    priority={"DENY":0,"DIRECT":1,"OTHER":2,"UNKNOWN":3,"PROXY":4}
    for key,hosts in HOSTS.items():
        process={"CLAUDE_CODE":"claude.exe","CODEX_CLI":"codex.exe"}.get(key)
        outcomes=[]
        for host in hosts:
            v,index,tag=route_for(config,host,engine,process,inbound)
            if v=="TUNNEL": v="UNKNOWN" if not actual else "PROXY" if tag==actual else "OTHER"
            outcomes.append((v,index))
        state,idx=min(outcomes,key=lambda a:priority[a[0]])
        result[key]={"code":state,"rule":idx}
    split=bool(ref[0][2] and ref[1][2] and ref[0][2]!=ref[1][2])
    blocked=[]
    for host in (*public,"api.ipquery.io","api6.ipify.org","api.ipify.org","api64.ipify.org"):
        kind,_,tag=route_for(config,host,engine,"IPHealthMonitor.exe",inbound)
        if kind in HARD or split or actual and tag and tag!=actual:
            blocked.append(host)
    return dict(engine=engine,items=result,blocked=blocked)

def unknown():
    return dict(engine="unknown",items={k:dict(code="UNKNOWN",rule=0) for k in HOSTS},blocked=[])

def inspect_runtime(pid,port,lite=False):
    """Parse a locally held runtime file only for one unambiguous listening process."""
    try:
        from enrichment import local_file
        p=psutil.Process(pid)
        engine={"xray.exe":"xray","sing-box.exe":"sing-box"}.get(p.name().casefold())
        if not engine:return unknown()
        choices=[f.path for f in p.open_files() if Path(f.path).name.lower() in
                 {"config.json","configtun.json","config_tun.json","sing-box.json","xray.json"}]
        if len(choices)!=1:return unknown()
        file=local_file(choices[0])
        stat=file.stat()
        raw=ld.filebytes(file,4_194_304)
        from contract import strict_json
        conf=strict_json(raw.decode('utf-8-sig'))
        if not p.is_running() or file.stat().st_mtime_ns!=stat.st_mtime_ns:return unknown()
        matches=[x for x in conf.get("inbounds",[]) if x.get("port",x.get("listen_port"))==port]
        if len(matches)!=1:return unknown()
        # Keep only non-sensitive fields required for outbound identity and indirection detection.
        keys=('tag','protocol','type','detour','proxySettings','outbounds','chain')
        partial={'outbounds':[{k:(v if k in keys[:3] else True) for k,v in o.items() if k in keys} for o in conf.get("outbounds",[])],
                 'routing':conf.get("routing",{}),'route':conf.get("route",{})}
        return classify(partial,engine,matches[0].get("tag"),lite)
    except Exception:
        return unknown()
