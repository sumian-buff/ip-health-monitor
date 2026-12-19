// IP Health 4 · offline Windows console client. No public requests or shell argument forwarding.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;
[assembly: AssemblyVersion("4.1.0.0")]
[assembly: AssemblyFileVersion("4.1.0.0")]
internal static class IPCheck {
    #pragma warning disable 0649
    internal class Result {
        public int pid,v,code;
        public string nonce,target,proxy,tag;
        public bool wait,soft,acknowledged,terminal,shield;
        public string[] covered;
        public string[] reasons,details;
    }
    #pragma warning restore 0649
    static readonly string Here=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
    static readonly string App=Path.GetDirectoryName(Here);
    static readonly int Session=Process.GetCurrentProcess().SessionId;
#if FIXTURE
    static readonly string Pipe="IPHealth4Fixture."+Environment.GetEnvironmentVariable("IP4_TEST_CHANNEL");
#else
    static readonly string Pipe="IPHealth4."+Session+"."+WindowsIdentity.GetCurrent().User.Value;
#endif
    static bool Equal(string a,string b){return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
    static volatile bool stop=false,childStarted=false;
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out int pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int GetPackagePathByFullName(string name,ref int len,StringBuilder result);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int GetPackagesByPackageFamily(string family,ref int n,IntPtr names,ref int len,IntPtr buffer);
    [DllImport("wintrust.dll",ExactSpelling=true)]
    static extern int WinVerifyTrust(IntPtr owner,ref Guid action,ref Trust data);
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct FileInfoTrust {public int len;[MarshalAs(UnmanagedType.LPWStr)]public string filename;public IntPtr handle,subject;}
    [StructLayout(LayoutKind.Sequential)]
    struct Trust {
        public int len;public IntPtr policy,sip;public int ui,revoke,choice;public IntPtr info;
        public int action;public IntPtr state,url;public int flags,context;public IntPtr sig;
    }
    static bool TrustedImage(string file,string tool) {
        var info=new FileInfoTrust{len=Marshal.SizeOf(typeof(FileInfoTrust)),filename=file};
        var pointer=Marshal.AllocHGlobal(info.len);
        Marshal.StructureToPtr(info,pointer,false);
        try{
            var data=new Trust{len=Marshal.SizeOf(typeof(Trust)),ui=2,revoke=0,choice=1,info=pointer,flags=0x1000|0x10};
            Guid verify=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            if(WinVerifyTrust(new IntPtr(-1),ref verify,ref data)!=0)return false;
            var certificate=new X509Certificate2(X509Certificate.CreateFromSignedFile(file));
            var publisher=certificate.GetNameInfo(X509NameType.SimpleName,false);
            return (tool=="codex" ? new[]{"OpenAI","OpenAI, L.L.C.","OpenAI OpCo, LLC","OpenAI, LLC"} :
                new[]{"Anthropic","Anthropic, PBC","Anthropic PBC"}).Any(n=>Equal(n,publisher));
        }catch{return false;}
        finally{
            Marshal.DestroyStructure(pointer,typeof(FileInfoTrust));
            Marshal.FreeHGlobal(pointer);
        }
    }
    static string StoreCodex() {
        const string family="OpenAI.Codex_2p2nqsd0c76g0";
        int n=0,len=0;
        if(GetPackagesByPackageFamily(family,ref n,IntPtr.Zero,ref len,IntPtr.Zero)!=122||n<1||n>32||len>65535)return null;
        var buf=Marshal.AllocHGlobal(len*2);
        var names=Marshal.AllocHGlobal(n*IntPtr.Size);
        var list=new List<string>();
        try {
            if(GetPackagesByPackageFamily(family,ref n,names,ref len,buf)!=0)return null;
            for(int i=0;i<n;i++){
                string pkg=Marshal.PtrToStringUni(Marshal.ReadIntPtr(names,i*IntPtr.Size));
                if(!Regex.IsMatch(pkg,@"^OpenAI\.Codex_[0-9.]+_x64__2p2nqsd0c76g0$"))continue;
                int l=32768;
                var b=new StringBuilder(l);
                if(GetPackagePathByFullName(pkg,ref l,b)!=0)continue;
                if(!Equal(b.ToString(),Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"WindowsApps",pkg)))continue;
                var file=Path.Combine(b.ToString(),"app","resources","codex.exe");
                if(File.Exists(file))list.Add(file);
            }
        }finally{Marshal.FreeHGlobal(buf);Marshal.FreeHGlobal(names);}
        return list.Count==1?list[0]:null;
    }
    static bool Plain(string file) {
        if(!Path.IsPathRooted(file)||file.StartsWith(@"\\")||file.Contains(";"))return false;
        for(string f=Path.GetFullPath(file);f!=null;f=Path.GetDirectoryName(f)){
            if((File.GetAttributes(f)&FileAttributes.ReparsePoint)!=0)return false;
        }
        return true;
    }
    static bool Covered(Result answer,string bin) {
        if(!answer.shield)return true;
        if(answer.covered==null||answer.covered.Length>3)return false;
        using(var sha=System.Security.Cryptography.SHA256.Create()){
            string id=BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(bin.ToUpperInvariant()))).Replace("-","").ToLowerInvariant();
            return answer.covered.Contains(id);
        }
    }
    static string SelectTool(string target){
#if FIXTURE
        var fixture=Path.Combine(App,"FixtureChild.exe");
        return File.Exists(fixture)?fixture:null;
#else
        if(target=="codex"){
            var registered=StoreCodex();
            if(registered!=null&&Plain(registered))return registered;
        }
        string exe=target+".exe";
        foreach(var f in new[]{
          Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),".local","bin",exe),
          Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Programs",target,exe),
          Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),target,exe)}){
            if(File.Exists(f)&&Plain(f)&&TrustedImage(f,target))return f;
        }
        return null;
#endif
    }
    static byte[] ReadLine(NamedPipeClientStream c,int limit){
        var data=new byte[16384];int offset=0;
        var timer=Stopwatch.StartNew();
        while(offset<data.Length){
            var op=c.BeginRead(data,offset,data.Length-offset,null,null);
            using(var e=op.AsyncWaitHandle) {
                int remain=limit-(int)timer.ElapsedMilliseconds;
                if(remain<=0||!e.WaitOne(remain))throw new TimeoutException();
                int n=c.EndRead(op);
                if(n==0)throw new EndOfStreamException();
                offset+=n;
                if(data[offset-1]==10)return data.Take(offset-1).ToArray();
            }
        }
        throw new InvalidDataException();
    }
    static Result Request(string target,bool allow,int ms){
        var time=Stopwatch.StartNew();
#if FIXTURE
        string expected=Environment.GetEnvironmentVariable("IP4_TEST_SERVER");
#else
        string expected=Path.Combine(App,"IPHealthMonitor.exe");
#endif
        using(var c=new NamedPipeClientStream(".",Pipe,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification)){
            c.Connect(Math.Min(ms,280));
            int pid;
            if(!GetNamedPipeServerProcessId(c.SafePipeHandle,out pid))throw new InvalidDataException();
            using(var server=Process.GetProcessById(pid)){
                if(server.SessionId!=Session||!Equal(server.MainModule.FileName,expected)||!Plain(expected))throw new InvalidDataException();
#if !FIXTURE
                if(FileVersionInfo.GetVersionInfo(expected).ProductVersion!="4.1.0")throw new InvalidDataException();
#endif
                var started=server.StartTime;
                string nonce=Guid.NewGuid().ToString("N");
                var json=new JavaScriptSerializer{MaxJsonLength=16384,RecursionLimit=8};
                byte[] req=Encoding.ASCII.GetBytes(json.Serialize(new{v=4,nonce=nonce,target=target,allow=allow}));
                c.Write(req,0,req.Length);
                string line=Encoding.UTF8.GetString(ReadLine(c,ms-(int)time.ElapsedMilliseconds));
                var response=json.Deserialize<Result>(line);
                if(response==null||response.v!=4||response.target!=target||response.nonce!=nonce||response.pid!=pid||
                   response.code<0||response.code>2||String.IsNullOrEmpty(response.tag)||response.reasons==null||
                   response.details==null||server.HasExited||started!=server.StartTime||time.ElapsedMilliseconds>ms)throw new InvalidDataException();
                return response;
            }
        }
    }

    static string[] hosts(string t){
        string[] c={"claude.ai","api.anthropic.com","console.anthropic.com","platform.claude.com"};
        string[] o={"chatgpt.com","api.openai.com"};
        if(t=="claude")return c;
        if(t=="codex")return o;
        return new[]{"www.cloudflare.com","ipinfo.io","api.ipinfo.io"};
    }
    static string CheckSettings(string t,string proxy){
        if(String.IsNullOrEmpty(proxy))return null;
        bool https=false;
        foreach(string key in new[]{"HTTP_PROXY","HTTPS_PROXY","ALL_PROXY"}){
            string val=(Environment.GetEnvironmentVariable(key)??"").Trim();
            if(val=="")continue;
            if(!Equal(val,proxy)&&!Equal(val,proxy+"/"))return key+" 和已确认的本地代理不同";
            if(key=="HTTPS_PROXY")https=true;
        }
        var skip=Environment.GetEnvironmentVariable("NO_PROXY")??"";
        foreach(string s in Regex.Split(skip,@"[,;\s]+")){
           if(s=="")continue;
           if(s=="*")return "NO_PROXY 指示全部绕过代理";
           if(s=="::1"||s=="[::1]")continue;
           string v=s.TrimEnd('.').TrimStart('.');
           if(v.EndsWith(":443"))v=v.Substring(0,v.Length-4).TrimEnd('.');
           else if(Regex.IsMatch(v,@"^[A-Za-z0-9.-]+:[0-9]{1,5}$")){
               int port=int.Parse(v.Substring(v.LastIndexOf(':')+1));
               if(port>0&&port<=65535)continue;
           }
           if(v.StartsWith("*."))v=v.Substring(2);
           if(v.Contains("*")||v.Contains("/")||v.Contains("?")||v.Contains(":"))return "部分 NO_PROXY 规则无法安全核对";
           if(hosts(t).Any(h=>Equal(h,v)||h.EndsWith("."+v,StringComparison.OrdinalIgnoreCase)))return "NO_PROXY 命中了本次目标";
        }
        if(t!="line"&&!https)return "这个终端没有已核实的 HTTPS_PROXY，请在使用原代理的终端重试";
        if(t!="line"){
            var cwd=Directory.GetCurrentDirectory();
            if(cwd.StartsWith(@"\\")||!Plain(cwd))return "请在可信的本地目录运行";
            if(t=="claude"&&(!String.IsNullOrEmpty(Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR"))||
               !String.IsNullOrEmpty(Environment.GetEnvironmentVariable("ANTHROPIC_BASE_URL"))))return "检测到 Claude 自定义入口，尚未核实";
            if(t=="codex"&&(!String.IsNullOrEmpty(Environment.GetEnvironmentVariable("OPENAI_BASE_URL"))||
               !String.IsNullOrEmpty(Environment.GetEnvironmentVariable("CODEX_HOME"))))return "检测到 Codex 自定义配置来源，尚未核实";
            for(string dir=cwd;dir!=null;dir=Path.GetDirectoryName(dir)){
                string inner=Path.Combine(dir,t=="claude"?".claude":".codex");
                if(!Directory.Exists(inner))continue;
                if(!Plain(inner))return "当前目录下的工具配置位置未核实";
                if(Equal(inner,Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),t=="claude"?".claude":".codex")))continue;
                if(t=="claude"&&(File.Exists(Path.Combine(inner,"settings.json"))||File.Exists(Path.Combine(inner,"settings.local.json")))||
                   t=="codex"&&File.Exists(Path.Combine(inner,"config.toml")))return "此项目可能有独立配置，无法确认覆盖项";
            }
        }
        return null;
    }
    static void Print(int code,string txt){
        if(!Console.IsOutputRedirected)Console.ForegroundColor=code==0?ConsoleColor.Green:code==1?ConsoleColor.Yellow:ConsoleColor.Red;
        Console.WriteLine(txt);if(!Console.IsOutputRedirected)Console.ResetColor();
    }
    static int Usage(){
        Console.WriteLine("用法  ipcheck [--target claude|codex] [--wait 45] [--allow-warn]");
        Console.WriteLine("      ipcheck run claude|codex [--wait 45] [--allow-warn]");
        Console.WriteLine("0 本次条件满足   1 需查看提醒   2 未就绪或已阻止。成功启动后返回目标自身退出码。");
        return 2;
    }
    static int Terminal(){
        if(!Plain(Here))return 2;
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"cmd.exe"),"/d /k"){
            UseShellExecute=false,WorkingDirectory=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)};
        info.EnvironmentVariables["PATH"]=Here+";"+(info.EnvironmentVariables["PATH"]??"");
        info.EnvironmentVariables["NoDefaultCurrentDirectoryInExePath"]="1";
        using(var p=Process.Start(info))return p==null?2:0;
    }
    static int Core(string[] args){
        Console.OutputEncoding=new UTF8Encoding(false);
        if(args.Length==1&&args[0]=="--help"){Usage();return 0;}
        if(args.Length==1&&args[0]=="--terminal")return Terminal();
        bool run=false,allow=false;
        string target="line";int seconds=-1;
        for(int n=0;n<args.Length;n++){
            string v=args[n];
            if(v=="--allow-warn"&&!allow)allow=true;
            else if(v=="--wait"&&seconds<0&&++n<args.Length){
                if(!int.TryParse(args[n],out seconds)||seconds<1||seconds>300)return Usage();
            }else if((v=="run"||v=="--target")&&target=="line"&&++n<args.Length){
                target=args[n];run=v=="run";
                if(target!="claude"&&target!="codex")return Usage();
            }else return Usage();
        }
        Console.CancelKeyPress+=(s,e)=>{if(!childStarted){stop=true;e.Cancel=true;}else e.Cancel=true;};
        var sw=Stopwatch.StartNew();
        int cap=seconds>0?seconds*1000:900;
        Result r=null;
        bool waiting=false;
        while(!stop&&sw.ElapsedMilliseconds<cap){
            int remain=cap-(int)sw.ElapsedMilliseconds;
            if(remain<25)break;
            try{r=Request(target,allow,Math.Min(815,remain));}
            catch{r=null;}
            if(r!=null&&!r.wait)break;
            if(seconds<=0 && r!=null && r.shield && run && target=="claude" && r.wait){
                seconds=12;cap=12000;
            }
            if(seconds<=0)break;
            if(!waiting){Console.WriteLine("正在等待监测器和本轮核验…");waiting=true;}
            Thread.Sleep(Math.Max(0,Math.Min(650,cap-(int)sw.ElapsedMilliseconds)));
        }
        if(stop){Print(2,"检查已取消，未启动程序。");return 2;}
        if(r==null||sw.ElapsedMilliseconds>=cap){
            Print(2,seconds>0?"等待超时，未启动程序。":"未获得监测器的实时答复。请打开同版本的 IP 健康监测。");
            return 2;
        }
        string conflict=CheckSettings(target,r.proxy);
        int code=conflict!=null?2:r.code;
        string bin=null;
        if(target!="line"&&code!=2){
            if(!r.terminal)conflict="请在监测器的设置中勾选「我使用终端」。加入 PATH 是可选项。";
            else {
                try{bin=SelectTool(target);}catch{}
                if(bin==null)conflict="没有找到可信的 "+target+" 原生程序。请核对官方安装方式。";
                else if(!Covered(r,bin))conflict="当前原生程序路径未被 Claude 保护覆盖，未启动。";
            }
            if(conflict!=null)code=2;
        }
        Print(code,code==0?(target=="line"?"线路符合预期 · 仅检查公共线路":"启动条件满足 · "+target):
              code==1?"需要查看提醒 · 尚未启动":"未就绪或存在风险 · 未启动");
        if(conflict!=null)Console.WriteLine("  "+conflict);
        foreach(string reason in r.reasons)Console.WriteLine("  "+reason);
        if(code==1&&r.soft)Console.WriteLine("  了解范围后可加 --allow-warn 仅确认这一次。");
        if(r.acknowledged&&code==0)Console.WriteLine("  已当次确认补充提醒。");
        foreach(string line in r.details)Console.WriteLine("  "+line);
        if(target=="line")Console.WriteLine("  终端代理变量 "+(conflict!=null?"存在冲突":String.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("HTTPS_PROXY"))?"未完整设置，目标未核实":"已对照"));
        Console.WriteLine("本次检查不验证账号，也不保证程序启动后的路线。");
        if(!run||code!=0)return code;
        using(var pinned=new FileStream(bin,FileMode.Open,FileAccess.Read,FileShare.Read)){
            if(!Plain(bin)||!Equal(bin,SelectTool(target))||stop)return 2;
            Result last=Request(target,allow,800);
            if(last.code!=0||last.tag!=r.tag||last.pid!=r.pid||!last.terminal||last.proxy!=r.proxy||last.shield!=r.shield||!Covered(last,bin)||
               CheckSettings(target,last.proxy)!=null||stop){
                Print(2,"启动前状态有变化，已停止。");return 2;
            }
            var info=new ProcessStartInfo(bin){UseShellExecute=false,WorkingDirectory=Directory.GetCurrentDirectory()};
            using(var job=Process.Start(info)){
                if(job==null)return 2;
                childStarted=true;
                Console.WriteLine("检查通过，已启动 "+target+"。");
                job.WaitForExit();
                Console.WriteLine("目标程序退出码 "+job.ExitCode);return job.ExitCode;
            }
        }
    }
    public static int Main(string[] args){
        try{return Core(args);}catch{Print(2,"未能完成实时核对或创建目标进程，操作已停止。");return 2;}
    }
}
