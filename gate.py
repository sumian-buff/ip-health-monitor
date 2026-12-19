"""Read-only, per-session status, with per-target decisions independent of tray color."""
import os,re,sys,time,threading,queue,secrets
from pathlib import Path
import psutil, win32event,win32api,win32file,win32pipe,win32security,win32ts,winerror
import pywintypes
import audit,contract,localdata as ld, surface

TARGETS={"line":None,"claude":"CLAUDE_CODE","codex":"CODEX_CLI"}
def verdict(m,target,allow=False):
    if target not in TARGETS: raise ValueError("TARGET")
    hard=[];review=[];soft=[];wait=[]
    scope=TARGETS[target]
    d=m["colors"];x=m["x"];e=m["enhanced"]
    if not m["pin"]:hard.append("请先到桌面程序完成固定出口绑定")
    if d["route"]=="RED":hard.append("公共线路异常，先恢复原线路")
    if d["route"]=="GRAY" or not x["paired"] or x["epoch"]!="CURRENT":
        wait.append("等待同一轮两家核验")
    if m['reason'] not in ("OK","STABILIZE","NEW_PROBE","GUARD","LOCAL_INCOMPLETE"):
        hard.append(surface.RULES.get(m['reason'],"本机前置条件尚未核实"))
    elif m['reason']!="OK":wait.append(surface.RULES[m["reason"]])
    if x["asn"]=="REQUIRED_MISSING" or x["proxy"]!="OK" or x["pin"]!="OK":
        wait.append("代理身份、出口或网络归属尚未核实")
    shield=e.get("shield",{})
    if target=="claude" and shield.get("enabled"):
        if shield.get("state") in ("CHECK","PROBING","WORKING","LINE","IDLE","RECOVERY"):
            wait.append(shield["title"]+"，请等待本机保护核验")
        elif not shield.get("open") or shield.get("expires",0)<=time.monotonic() or d["guard"]!="GREEN":
            hard.append("Claude 保护未放行，请先查看桌面灯")
        elif not shield.get("cli"):
            hard.append("未覆盖这个原生 Claude Code 入口，请先核对安装位置")
    if e.get("guarded"):
        if d["guard"]=="RED":hard.append("Claude 守护已暂停")
        elif d["guard"]!="GREEN" or not e.get("verified"):wait.append("等待本机守护身份与新报告")
    if d["route"]=="YELLOW":review.append("公共出口存在未解决告警，不能忽略")
    if m["recovery"]:review.append("正在自动复查，请等第二轮通过")
    if e["db_drift"]:soft.append("本地库与在线地区不一致")
    if scope:
        for incident in m["issues"]:
            if incident.get("subject")!=scope or incident.get("binding")=="OTHER" or incident.get("origin")!="MANUAL":continue
            (hard if incident["severity"]=="RED" else review).append("这个工具还有一项未结的人工异常")
        if scope in e.get("bypass",[]):hard.append("该目标命中本机代理例外，先核对实际配置")
        static=e["audit"]["items"].get(scope,{}).get("code","UNKNOWN")
        if static in audit.HARD:hard.append(audit.NAMES[static]+"，未启动")
        elif static!="PROXY":soft.append("外部规则集未静态展开，分流未完全核实")
        if target=="claude" and not m['cfg']['network']['proxy_url'].startswith('http://'):
            hard.append("Claude Code 不支持当前 SOCKS 代理")
        if target=="claude" and e.get("claude_state") in ("CHANGED","INVALID"):
            hard.append("Claude 代理配置冲突或无法核实")
    return dict(code=2 if hard or wait else 1 if review or soft and not allow else 0,
            wait=bool(wait and not hard),soft=bool(soft and not review and not wait and not hard),
            reasons=list(dict.fromkeys(hard+wait+review+soft)),acknowledged=bool(allow and soft and not (review or hard or wait)))

def summarize(m,target,allow):
    v=verdict(m,target,allow)
    e=m["enhanced"]
    shield=e.get("shield",{})
    if target=="claude" and shield.get("enabled"):
        v.update(shield=True,covered=shield.get("cli",[]))
    cf,ip=m["series"][:2]
    details=[m["address"]+" · Cloudflare "+cf["value"]+" / IPinfo "+ip["value"],
          "本地库  "+e["offline"]["text"],"IPQuery  "+e["rep"]["text"],
          "守护  "+({"GREEN":"已核实","GRAY":"待核实","RED":"暂停","NA":"通用模式，未接入"}[m["colors"]["guard"]]),
          "IPv6  "+{"CANDIDATE":"有候选旁路，尚未证实","NOT_SEEN":"未发现候选路径"}.get(m["x"]["v6"],"未核实")+" · 时区  "+e["zone"]]
    if shield.get("enabled"):
        details[2]="Claude 保护  "+shield["title"]+" · 已识别 "+str(shield["count"])+" 个程序"
    for k in ([TARGETS[target]] if target!="line" else ["CLAUDE_CODE","CODEX_CLI","CHATGPT","GEMINI","PAYPAL"]):
        details.append({"CLAUDE_CODE":"Claude Code","CODEX_CLI":"Codex CLI"}.get(k,k)+"  "+audit.NAMES.get(e["audit"]["items"][k]["code"],"未核实"))
    v.update(details=details,proxy=m["cfg"]["network"]["proxy_url"],
             tag=e["monitor_id"]+"."+m["epoch"]+"."+str(m["rev"]),terminal=bool(m["cfg"]["extras"]["terminal"]))
    return v

def sidstr():return win32security.ConvertSidToStringSid(ld.user_sid())
def session():return win32ts.ProcessIdToSessionId(os.getpid())
def name():return r"\\.\pipe\IPHealth4."+str(session())+"."+sidstr()

def security():
    sa=win32security.SECURITY_ATTRIBUTES()
    sa.bInheritHandle=False
    sa.SECURITY_DESCRIPTOR=win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
       "D:P(A;;GA;;;"+sidstr()+")",win32security.SDDL_REVISION_1)
    return sa

class Server(threading.Thread):
    def __init__(self,engine,*,client=None,channel=None):
        super().__init__(daemon=True,name="IPHealth.LocalGate")
        self.engine=engine
        self.client=Path(client) if client else Path(sys.executable).resolve().parent/"bin"/"ipcheck.exe"
        self.channel=channel or name()
        self.quit_event=win32event.CreateEvent(None,True,False,None)
        self.ready=threading.Event()
        self.closed=False
        self.error=None
    def close(self):
        if self.closed:return
        win32event.SetEvent(self.quit_event)
        if self.ident is not None:self.join(3)
        if not self.is_alive():
            self.quit_event.Close()
            self.closed=True
    def io(self,pipe,op,data=None,ms=650):
        ov=pywintypes.OVERLAPPED()
        ov.hEvent=win32event.CreateEvent(None,True,False,None)
        try:
            try:
                if op=="accept":win32pipe.ConnectNamedPipe(pipe,ov)
                elif op=="read":_,buf=win32file.ReadFile(pipe,win32file.AllocateReadBuffer(1536),ov)
                else:win32file.WriteFile(pipe,data,ov)
            except pywintypes.error as ex:
                if ex.winerror==winerror.ERROR_PIPE_CONNECTED and op=="accept":return
                if ex.winerror!=winerror.ERROR_IO_PENDING:raise
            code=win32event.WaitForMultipleObjects((self.quit_event,ov.hEvent),False,ms)
            if code!=1:
                win32file.CancelIo(pipe)
                try:win32file.GetOverlappedResult(pipe,ov,True)
                except pywintypes.error:pass
                raise TimeoutError
            size=win32file.GetOverlappedResult(pipe,ov,False)
            if op=="read":return bytes(buf[:size])
        finally:ov.hEvent.Close()
    def session(self,h):
        pid=win32pipe.GetNamedPipeClientProcessId(h)
        caller=psutil.Process(pid)
        if win32ts.ProcessIdToSessionId(pid)!=session() or Path(caller.exe())!=self.client:return
        payload=self.io(h,"read",ms=400)
        data=contract.strict_json(payload.decode("ascii"))
        if not isinstance(data,dict) or set(data)!={"v","nonce","target","allow"} or data["v"]!=4 or type(data["allow"])!=bool:return
        if data["target"] not in TARGETS or not re.fullmatch("[a-f0-9]{32}",data["nonce"]):return
        out=queue.Queue(1)
        deadline=time.monotonic()+0.64
        self.engine.terminal_queue.put_nowait((deadline,data,out))
        self.engine.wake.set()
        answer=out.get(timeout=0.65)
        if answer is None or time.monotonic()>deadline or not caller.is_running():return
        raw=ld.canonical(dict(answer,v=4,nonce=data["nonce"],target=data["target"],pid=os.getpid()))+b"\n"
        if len(raw)>16384:return
        self.io(h,"write",raw)
        # Wait for the reader to finish instead of discarding buffered bytes on disconnect.
        try:self.io(h,"read",ms=180)
        except Exception:pass
    def run(self):
        try:
            h=win32pipe.CreateNamedPipe(self.channel,win32pipe.PIPE_ACCESS_DUPLEX|0x80000|win32file.FILE_FLAG_OVERLAPPED,
                    win32pipe.PIPE_TYPE_MESSAGE|win32pipe.PIPE_READMODE_MESSAGE|win32pipe.PIPE_REJECT_REMOTE_CLIENTS,
                    1,16384,1536,500,security())
            self.engine.ipc_state="就绪"
            self.ready.set()
            try:
                while win32event.WaitForSingleObject(self.quit_event,0)!=0:
                    try:
                        self.io(h,"accept",ms=win32event.INFINITE)
                        self.session(h)
                    except Exception as exc:
                        self.error=type(exc).__name__
                    finally:
                        try:win32pipe.DisconnectNamedPipe(h)
                        except pywintypes.error:pass
            finally:h.Close()
        except Exception as exc:
            self.error=type(exc).__name__
            self.engine.ipc_state="不可用"
        finally:self.ready.set()
