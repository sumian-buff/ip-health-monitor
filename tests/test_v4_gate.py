"""V16–V22 tests use a dedicated local pipe and a synthetic child image."""
import copy, os, psutil, queue, threading, json, subprocess,time,winreg, secrets
from pathlib import Path
import pytest
import audit, gate, localdata as ld, pathlinks
from test_v4_core import runner,check,confirm

@pytest.mark.parametrize("engine",["xray","sing-box"])
@pytest.mark.parametrize("code",["DIRECT","DENY","UNKNOWN","OTHER","PROXY"])
def test_V16_scoped_rules(engine,code):
    x=engine=="xray"
    tag={"DIRECT":"d","DENY":"b","OTHER":"a"}.get(code,"p")
    f={"domain":["domain:paypal.com"],"outboundTag":tag} if x else {"domain_suffix":["paypal.com"],"outbound":tag}
    rules=[f]
    if code=="UNKNOWN":rules.insert(0,{"domain":["geosite:private"],"outboundTag":"d"} if x else {"rule_set":["list"],"outbound":"d"})
    data={"outbounds":[{"tag":k,("protocol" if x else "type"):v} for k,v in
          [("p","vless"),("d","freedom" if x else "direct"),("a","trojan"),("b","blackhole" if x else "block")]],
          ("routing" if x else "route"):{"rules":rules}}
    v=audit.classify(data,engine)
    assert v["items"]["PAYPAL"]["code"]==code
    if code!="UNKNOWN":assert v["items"]["CODEX_CLI"]["code"]=="PROXY"
    assert audit.match(f,"notpaypal.com",engine)==False
    assert audit.match(f,"Sub.PAYPAL.COM.",engine)

def test_V17_unresolved_precedence():
    data=dict(routing=dict(rules=[dict(ip=['geoip:us'],outboundTag="direct"),dict(domain=['domain:paypal.com'],outboundTag='proxy')]))
    assert audit.route_for(data,"paypal.com","xray")[0]=="UNKNOWN"
    assert audit.route_for(data,"claude.ai","mihomo")[0]=="UNKNOWN"

class MemoryPath:
    def __init__(self,v): self.value=(v,winreg.REG_EXPAND_SZ); self.written=0
    def get(self):return self.value
    def put(self,old,new):
        assert old==self.value
        self.value=(new,self.value[1]);self.written+=1

@pytest.mark.parametrize("old",[None,"",r"%USERPROFILE%\Tools;C:\Bin;",r"C:\abc;"*300])
def test_V26_userpath_exact(tmp_path,old):
    directory=r"C:\Program Files\IPHealth\bin"
    api=MemoryPath(old)
    def setp(flag,term=True,confirm=True):
        return pathlinks.set_owned(tmp_path,directory,flag,terminal=term,confirmed=confirm,api=api)
    for term,consent in [(False,True),(True,False),(False,False)]:
        with pytest.raises(ValueError):setp(True,term,consent)
    assert api.written==0
    assert setp(True)=="ADDED"
    assert setp(True)=="OWNED" and api.written==1
    assert api.get()[0].endswith(directory) and api.get()[1]==winreg.REG_EXPAND_SZ
    assert setp(False)=="REMOVED"
    assert api.get()[0]==old
    assert setp(False)=="UNOWNED"
    api.value=(directory.lower(),winreg.REG_SZ)
    assert setp(True)=="EXISTS"
    assert setp(False)=="UNOWNED" and api.get()[0]==directory.lower()

def test_V26_userpath_preserve_edit(tmp_path):
    api=MemoryPath("A;B")
    directory=r"C:\IPHealth\bin"
    setp=lambda b:pathlinks.set_owned(tmp_path,directory,b,terminal=True,confirmed=True,api=api)
    setp(True);api.value=(api.get()[0]+";C",winreg.REG_EXPAND_SZ);setp(False)
    assert api.get()[0]=="A;B;C"
    with pytest.raises(ValueError):pathlinks.add("X"*32762,directory)
    with pytest.raises(ValueError):pathlinks.subtract(directory+";"+directory,directory)

@pytest.fixture(scope='module')
def client(tmp_path_factory):
    basedir=tmp_path_factory.mktemp('gate-native')
    cc=Path(os.environ['WINDIR'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    flags=[str(cc),'/nologo','/platform:x64','/target:exe','/codepage:65001','/optimize+']
    (basedir/'bin').mkdir()
    exe=basedir/'bin/ipcheck.exe'
    stub=basedir/'Stub.cs'
    stub.write_text('using System;class Demo {static int Main(){Console.WriteLine("ONLY_FIXTURE");if(Console.IsInputRedirected)Console.WriteLine("ECHO="+Console.ReadLine());return 37;}}')
    for extra in (['/define:FIXTURE','/r:System.Web.Extensions.dll','/out:'+str(exe),str(ld.ASSET/'manager/IPCheck.cs')],
          ['/out:'+str(basedir/"FixtureChild.exe"),str(stub)]):
        subprocess.run(flags+extra,check=True,creationflags=0x08000000)
    return exe

@pytest.fixture(scope="module")
def desk(client,tmp_path_factory):
    class FakeDesktop:
        wake=threading.Event()
        terminal_queue=queue.Queue(4)
        bad=False;switch=False;stuck=False
        count=0
    e=FakeDesktop()
    with runner(tmp_path_factory.mktemp('w4')) as (engine,host):
        check(engine)
        m=copy.deepcopy(confirm(engine))
    m["cfg"]["network"]["proxy_url"]="http://127.0.0.1:10808"
    m["cfg"]["extras"]["terminal"]=True
    m['enhanced']['db_drift']=False
    e.m=m
    channel=secrets.token_hex(8)
    e.channel=channel
    s=gate.Server(e,client=client,channel=r"\\.\pipe\IPHealth4Fixture."+channel)
    s.start();s.ready.wait(1)
    assert not s.error
    halt=threading.Event()
    def loop():
        while not halt.is_set():
            try:deadline,r,q=e.terminal_queue.get(timeout=.05)
            except queue.Empty:continue
            e.count+=1
            if e.stuck:continue
            ans=gate.summarize(e.m,r['target'],r['allow'])
            if e.switch:ans["tag"]+=str(e.count)
            q.put(ans)
    thread=threading.Thread(target=loop,daemon=True)
    thread.start()
    def send(words,custom=None,stdin="demo"):
        env=dict(os.environ)
        for key in ('ALL_PROXY','HTTPS_PROXY','HTTP_PROXY','NO_PROXY','OPENAI_BASE_URL','CODEX_HOME','CLAUDE_CONFIG_DIR','ANTHROPIC_BASE_URL'):
            env.pop(key,None)
        env.update(IP4_TEST_CHANNEL=channel,IP4_TEST_SERVER=psutil.Process().exe(),HTTPS_PROXY="http://127.0.0.1:10808")
        env.update(custom or {})
        start=time.monotonic()
        p=subprocess.run([str(client),*words.split()],env=env,timeout=4,creationflags=0x08000000,cwd=client.parent,
                input=stdin,text=True,encoding='utf8',stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        return p.returncode,p.stdout,time.monotonic()-start
    try:yield e,send
    finally:
        s.close();halt.set();thread.join(1)
        assert not s.is_alive()
def test_V20_current(desk):
    e,send=desk
    rc,out,elapsed=send("")
    assert rc==0 and "线路符合预期" in out and elapsed<1,(rc,out,elapsed)
    assert "192.0.2.77" not in out
    env={'IP4_TEST_SERVER':'C:\\invalid.exe'}
    assert send("",env)[0]==2
    e.stuck=True
    try:assert send("")[0]==2
    finally:e.stuck=False

def test_V21_unknown_vs_explicit(desk):
    e,send=desk
    for tool,key in [('claude','CLAUDE_CODE'),('codex','CODEX_CLI')]:
        for state in ['UNKNOWN','DIRECT','OTHER','DENY','PROXY']:
            e.m['enhanced']['audit']['items'][key]['code']=state
            want=1 if state=='UNKNOWN' else 2 if state in audit.HARD else 0
            rc,out,duration=send("--target "+tool)
            assert rc==want,(rc,state,out)
            rc,out,_=send("run "+tool+" --allow-warn")
            assert rc==(2 if state in audit.HARD else 37),(rc,out)
            assert ('ONLY_FIXTURE' in out)==(state not in audit.HARD)
        e.m['enhanced']['audit']['items'][key]['code']="UNKNOWN"
    e.m["colors"]["route"]="YELLOW"
    try:assert send("run codex --allow-warn")[0]==1
    finally:e.m["colors"]["route"]="GREEN"
    e.m["x"]["paired"]=False
    try:
        rc,out,elapsed=send("run codex --wait 1 --allow-warn")
        assert 0.9<=elapsed<1.6 and rc==2 and "ONLY_FIXTURE" not in out
    finally:e.m["x"]["paired"]=True
    e.m["colors"]["route"]="RED"
    try:assert send("run codex --wait 45 --allow-warn")[0]==2
    finally:e.m["colors"]["route"]="GREEN"

def test_V22_unsafe(desk):
    e,send=desk
    for arg in ["run other","run codex -- --x","run cmd.exe","run claude extra","--wait 301","run codex /c"]:
        assert send(arg)[0]==2
    for env in [dict(HTTPS_PROXY=""),dict(ALL_PROXY="http://user:password@127.0.0.1:10808"),dict(NO_PROXY=".openai.com"),dict(NO_PROXY="*")]:
        rc,out,_=send("run codex --allow-warn",env)
        assert rc==2 and 'password' not in out and "ONLY_FIXTURE" not in out
    e.switch=True
    try:
        rc,out,_=send("run codex --allow-warn")
        assert rc==2 and "ONLY_FIXTURE" not in out
    finally:e.switch=False


@pytest.mark.parametrize("key",["nonce","pid","target","v"])
def test_V20_replayed_or_unbound(desk,monkeypatch,key):
    engine,send=desk
    encode=ld.canonical
    def malformed(d):
        if type(d)==dict and "nonce" in d and "details" in d:
            d=dict(d)
            d[key]={"nonce":"0"*32,"pid":0,"target":"line","v":3}[key]
        return encode(d)
    monkeypatch.setattr(ld,"canonical",malformed)
    rc,txt,_=send("run codex --allow-warn")
    assert rc==2 and "ONLY_FIXTURE" not in txt


def test_V20_windows_session_mismatch(desk,monkeypatch):
    _,send=desk
    monkeypatch.setattr(gate,"session",lambda :-1)
    rc,txt,_=send("run claude --allow-warn")
    assert rc==2 and "ONLY_FIXTURE" not in txt


@pytest.mark.parametrize("modification,exitcode",[
    ("inactive",2), ("gray",2), ("red",2), ("unverified",2), ("forced_proxy",2),
    ("stale",2), ("recovery",1), ("mixed",2), ("only_review",1), ("review_target",1),
    ("red_target",2), ("paypal",37), ("obsolete",37), ("optional",37),
    ("socks",2), ("closed",2), ("irrelevant",37), ("env",37)])
def test_V21_mandatory_conditions_and_scope(desk,modification,exitcode):
    engine,send=desk
    prior=engine.m
    m=copy.deepcopy(prior)
    m["enhanced"]["guarded"]=True
    m["enhanced"]["verified"]=True
    m["colors"]["guard"]="GREEN"
    m["enhanced"]["audit"]["items"]["CLAUDE_CODE"]["code"]="UNKNOWN"
    m["issues"]=[]
    e=m["enhanced"]
    extra={}
    if modification=="inactive":m["pin"]=None
    if modification=="gray":m["colors"]["guard"]="GRAY"
    if modification=="red":m["colors"]["guard"]="RED"
    if modification=="unverified":e["verified"]=False
    if modification=="forced_proxy":m["x"]["proxy"]="UNKNOWN"
    if modification=="stale":m["x"]["epoch"]="CHANGED"
    if modification=="recovery":m["recovery"]=True
    if modification=="only_review":m["colors"]["route"]="YELLOW"
    if modification=="optional":e["db_drift"]=True
    if modification=="mixed":
        m["colors"]["route"]="YELLOW"
        m["colors"]["guard"]="GRAY"
    if modification=="socks":
        m["cfg"]["network"]["proxy_url"]="socks5h://127.0.0.1:10808"
        extra=dict(HTTPS_PROXY=m["cfg"]["network"]["proxy_url"])
    if modification=="closed":m["cfg"]["extras"]["terminal"]=False
    if modification=="env":extra=dict(NO_PROXY=".notclaude.ai,api.anthropic.com:8080,localhost")
    if modification in ("review_target","red_target","paypal","obsolete","irrelevant"):
        m["issues"]=[dict(subject={"paypal":"PAYPAL","irrelevant":"MUSE"}.get(modification,"CLAUDE_CODE"),
            binding="OTHER" if modification=="obsolete" else "SAME",origin="MANUAL",
            severity="YELLOW" if modification=="review_target" else "RED")]
    engine.m=m
    try:
        rc,txt,_=send("run claude --allow-warn",extra,stdin="v4_line")
        assert rc==exitcode,(rc,txt)
        assert ("ONLY_FIXTURE" in txt)==(exitcode==37)
        if exitcode==37:
            assert "ECHO=v4_line" in txt and "37" in txt
    finally:engine.m=prior


@pytest.mark.parametrize("setting",[
    dict(NO_PROXY=".anthropic.com:443"),dict(NO_PROXY="*.claude.ai"),
    dict(CLAUDE_CONFIG_DIR=r"C:\synthetic"),dict(ANTHROPIC_BASE_URL="https://invalid.test"),
    dict(HTTP_PROXY="http://127.0.0.1:88"),dict(HTTPS_PROXY="socks5://127.0.0.1:10808")])
def test_V21_environment_recheck(desk,setting):
    _,send=desk
    rc,text,_=send("run claude --allow-warn",setting)
    assert rc==2 and "ONLY_FIXTURE" not in text


def test_V22_script_or_missing_candidate(desk,client):
    _,send=desk
    image=client.parent.parent/"FixtureChild.exe"
    moved=image.with_suffix(".archive")
    scripts=[client.parent/"codex.cmd",client.parent/"claude.ps1",client.parent/"claude.bat"]
    image.rename(moved)
    try:
        for f in scripts:f.write_text('echo NOT_A_VALID_TARGET')
        for name in ("codex","claude"):
            rc,txt,_=send("run "+name+" --allow-warn")
            assert rc==2 and 'NOT_A_VALID_TARGET' not in txt and 'ONLY_FIXTURE' not in txt
    finally:
        moved.rename(image)
        for f in scripts:f.unlink(missing_ok=True)


def test_V22_changed_before_final_check(desk,client,monkeypatch):
    e,send=desk
    image=client.parent.parent/"FixtureChild.exe"
    moved=image.with_suffix(".archive")
    original=gate.summarize
    def interrupted(*args,**kwargs):
        res=original(*args,**kwargs)
        if image.exists():image.rename(moved)
        return res
    monkeypatch.setattr(gate,'summarize',interrupted)
    try:
        rc,txt,_=send("run codex --allow-warn")
        assert moved.exists() and rc==2 and "ONLY_FIXTURE" not in txt
    finally:
        if moved.exists():moved.rename(image)


def test_V22_bad_child_image(desk,client):
    e,send=desk
    image=client.parent.parent/"FixtureChild.exe"
    real=image.read_bytes()
    try:
        image.write_bytes(b"INVALID_SYNTHETIC_EXECUTABLE")
        rc,txt,_=send("run codex --allow-warn")
        assert rc==2 and "ONLY_FIXTURE" not in txt
    finally:image.write_bytes(real)


def test_V26_win32_registration_and_broadcast(tmp_path,monkeypatch):
    """No real environment key is opened or changed. Verify exact Win32 calls."""
    import types,contextlib
    value=r"%SystemRoot%\System32;C:\Trial;C:\Other;"
    state=[value,winreg.REG_EXPAND_SZ]
    calls=[]
    @contextlib.contextmanager
    def openkey(hive, sub, reserved=0, flags=winreg.KEY_READ):
        assert hive==winreg.HKEY_CURRENT_USER and sub=="Environment" and reserved==0
        yield flags
    def write(flags,name,reserved,kind,new):
        assert name=="Path" and flags&winreg.KEY_SET_VALUE and reserved==0
        calls.append("write")
        state[:]=[new,kind]
    def announce(hwnd,msg,wparam,lp,flags,ms,out):
        assert hwnd==0xffff and msg==0x1A and wparam==0 and lp.value=="Environment"
        assert flags==2 and ms==750
        calls.append("broadcast")
        return 1
    api=types.SimpleNamespace(**{n:getattr(winreg,n) for n in (
        "KEY_QUERY_VALUE","KEY_SET_VALUE","REG_SZ","REG_EXPAND_SZ","HKEY_CURRENT_USER")},
        OpenKey=openkey,SetValueEx=write,QueryValueEx=lambda k,item:tuple(state))
    monkeypatch.setattr(pathlinks,"winreg",api)
    monkeypatch.setattr(pathlinks.ctypes.windll.user32,"SendMessageTimeoutW",announce)
    directory=r"C:\Tools\ipcheck\bin"
    for enable,expected in [(True,"ADDED"),(True,"OWNED"),(False,"REMOVED")]:
        assert pathlinks.set_owned(tmp_path,directory,enable,terminal=True,confirmed=True,
                                   api=pathlinks.UserPath())==expected
        assert state==[value+(";"+directory if enable else ""),winreg.REG_EXPAND_SZ]
    assert calls==["write","broadcast","write","broadcast"]
    state[0]+=";changes"
    with pytest.raises(ValueError,match="PATH_CHANGED"):
        pathlinks.UserPath().put((value,state[1]),"X")
    assert len(calls)==4


def test_V41_actual_client_rechecks_exact_protected_binary(desk,client):
    import hashlib,claude_shield as cs
    e,send=desk
    saved=e.m
    try:
        e.m=copy.deepcopy(saved)
        e.m["issues"]=[]
        e.m["enhanced"]["audit"]["items"]["CLAUDE_CODE"]["code"]="PROXY"
        executable=client.parent.parent/"FixtureChild.exe"
        key=hashlib.sha256(str(executable).upper().encode("utf-8")).hexdigest()
        value=cs.view("OPEN",enabled=True,registered=True,expires=time.monotonic()+60,
                      count=2,desktop=1,open=True,cli=["f"*64])
        cs.present(e.m,value)
        rc,out,_=send("run claude --allow-warn")
        assert rc==2 and "ONLY_FIXTURE" not in out and "未被" in out
        e.m["enhanced"]["shield"]["cli"]=[key]
        rc,out,_=send("run claude --allow-warn")
        assert rc==37 and "ONLY_FIXTURE" in out
        e.m["enhanced"]["shield"]["expires"]=0
        rc,out,_=send("run claude --allow-warn")
        assert rc==2 and "ONLY_FIXTURE" not in out
    finally:e.m=saved
