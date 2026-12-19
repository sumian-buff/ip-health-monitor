// Non-elevated test target. It never opens the WFP engine or creates a service.
using IPHealth.Shield;
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

internal static class ShieldChecks {
    static int n;
    static void Require(bool ok,string name) {
        if(!ok) throw new InvalidOperationException(name);
        n++;
    }
    static int Main(string[] args) {
        try { Run(args); return 0; }
        catch(Exception e) { Console.WriteLine("Check "+(n+1)+" failed "+e.GetType().Name+" "+e.Message); return 1; }
    }
    static void Run(string[] args) {
        Require(IntPtr.Size==8 && Marshal.SizeOf(typeof(N.Filter))==200 &&
            Marshal.SizeOf(typeof(N.Condition))==40,"abi");
        string key=new string('b',64);
        var reg=new Registration {Port=12345,Binding=key};
        string prefix="1|"+key+"|12345|901|123456|";
        Pulse active=Pulse.Parse(prefix+"8000|12000",reg,8000);
        Require(active.Live(8000)&&active.Live(11999)&&!active.Live(12000),"lifetime");
        foreach(string bad in new[]{null,"",new string('a',300),prefix+"0|0",prefix+"9000|10000",prefix+"5000|9000",
               prefix+"8000|12001",prefix+"8000|8000",prefix+"8000|0",prefix+"8000|12000\n",prefix+"8000|9000|0",
               prefix.Replace("1|","0|")+"8000|12000",prefix.Replace("901","4")+"8000|12000",
               prefix.Replace("12345|","12346|")+"8000|12000",prefix.Replace("bbbb","abbb")+"8000|12000",
               prefix.Replace("901","4294967299")+"8000|12000",prefix+"-1|5000"}) {
            Require(!Pulse.Parse(bad,reg,8000).Live(8000),"reject credentials");
        }
        string who;long started;
        int pid=Process.GetCurrentProcess().Id;
        Require(Identity.Inspect(pid,out who,out started)==SafeFiles.Image && who==SafeFiles.Owner,"process identity");
        var listener=new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        int port=((IPEndPoint)listener.LocalEndpoint).Port;
        try {
            Require(Listener.Owned(port,pid,started/10000),"listener");
            Require(!Listener.Owned(port,pid+10,started/10000),"pid");
            Require(!Listener.Owned(port,pid,started/10000+10),"recycle");
        } finally { listener.Stop(); }
        Require(!Listener.Owned(port,pid,started/10000),"no listener");
        Require(!Signature.Vendor(SafeFiles.Image),"unrelated exe");
        string dir=Path.Combine(Path.GetTempPath(),"IPHealthCandidates-"+Guid.NewGuid().ToString("N"));
        string user=Path.Combine(dir,"profile");
        string pf=Path.Combine(dir,"programs");
        string[] files={Path.Combine(user,@".local\bin\claude.exe"),
             Path.Combine(user,@"AppData\Local\Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.0.1\abcd456789ab\claude.exe"),
             Path.Combine(pf,@"WindowsApps\Claude_1.12.12.0_x64__pzs8sxrjxfjjc\app\Claude.exe"),
             Path.Combine(pf,@"WindowsApps\Claude_1.12.12.0_x64__pzs8sxrjxfjjc\app\resources\chrome-native-host.exe"),
             Path.Combine(pf,@"WindowsApps\Claude_1.12.12.0_x64__untrusted\app\Claude.exe"),
             Path.Combine(user,@".local\bin\node.exe"),
             Path.Combine(user,@"AppData\Local\AnthropicClaude\app-0.50.2\claude.exe"),
             Path.Combine(user,@"Temp\Claude.exe")};
        Require(!Directory.Exists(dir),"scratch");
        try {
            foreach(var f in files) { Directory.CreateDirectory(Path.GetDirectoryName(f)); File.WriteAllText(f,"example"); }
            var a=Targets.Discover(user,pf,x=>true);
            Require(a.MainCount==4 && a.Cli.Count==1 && a.DesktopCount==2 && a.Apps.Count==5,"layouts");
            Require(!a.Apps.Contains(files[4])&&!a.Apps.Contains(files[5])&&!a.Apps.Contains(files[7]),"scope");
            var b=Targets.Discover(user,pf,x=>false);
            Require(b.MainCount==0 && b.Cli.Count==0 && b.Rejected==4 && b.Apps.Count==0,"publisher");
            var c=Targets.Discover(user,pf,Signature.Vendor);
            Require(c.Apps.Count==0 && c.Rejected==4,"dummy signature");
        } finally {
            foreach(var f in files) if(File.Exists(f)) File.Delete(f);
            foreach(var f in files) for(string p=Path.GetDirectoryName(f);
               p!=null && p.StartsWith(dir+"\\",StringComparison.OrdinalIgnoreCase);
               p=Path.GetDirectoryName(p)) {
                if(Directory.Exists(p) && !Directory.EnumerateFileSystemEntries(p).Any()) Directory.Delete(p,false);
            }
            if(Directory.Exists(dir)) Directory.Delete(dir,false);
        }
        if(args.Length==1 && args[0]=="--local-read-only") {
            var found=Targets.Discover(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),SafeFiles.PF,Signature.Vendor);
            Console.WriteLine("Signed main programs {0}, desktop {1}, total {2}, skipped {3}",
                found.MainCount,found.DesktopCount,found.Apps.Count,found.Rejected);
        }
        Console.WriteLine("Offline checks passed "+n);
    }
}
