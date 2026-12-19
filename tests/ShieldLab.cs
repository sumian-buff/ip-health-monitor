#if SHIELD_TEST
// Explicit administrator integration test. Never link it into a public executable.
// The only test filter target is the installed test executable under the separate lab root.
// All network tests are local echo sockets, apart from SC Manager and local WFP calls.
using IPHealth.Shield;
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;

internal static class Lab {
    const string Key="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    static TextWriter log=Console.Out;
    static int checks;
    static bool failed;
    public static Targets TargetsForTest(Registration r) {
        var t=new Targets{MainCount=1,DesktopCount=1};
        t.Apps.Add(Setup.Program);
        t.Cli.Add(Setup.Program);
        return t;
    }
    static void Note(string s) { log.WriteLine(s); log.Flush(); }
    public static void Error(Exception e) {
        Note(e.GetType().Name+" "+e.Message+" "+e.StackTrace);
    }
    static void Expect(bool ok,string label) {
        checks++;
        Note((ok?"PASS ":"FAIL ")+label);
        if(!ok) failed=true;
    }
    static void Listen(TcpListener server) {
        server.Start();
        new Thread((ThreadStart)delegate {
            for(;;) {
                try {
                    TcpClient client=server.AcceptTcpClient();
                    ThreadPool.QueueUserWorkItem(delegate {
                        using(client) {
                            try {
                                var s=client.GetStream();
                                int x;
                                while((x=s.ReadByte())!=-1) s.WriteByte((byte)x);
                            } catch(IOException) { }
                        }
                    });
                } catch { return; }
            }
        }) {IsBackground=true}.Start();
    }
    static TcpClient Connect(IPAddress ip,int port) {
        var c=new TcpClient(ip.AddressFamily);
        c.ReceiveTimeout=c.SendTimeout=1300;
        try { c.Connect(ip,port); return c; }
        catch { c.Close(); throw; }
    }
    static bool Echo(TcpClient c) {
        try {
            var s=c.GetStream(); s.WriteByte(73);
            return s.ReadByte()==73;
        } catch { return false; }
    }
    static bool Allowed(IPAddress ip,int port) {
        try { using(var c=Connect(ip,port)) return Echo(c); }
        catch(Exception e) { Note("control "+ip+" "+e.Message); return false; }
    }
    static bool Denied(IPAddress ip,int port) {
        try { using(var c=Connect(ip,port)) return false; }
        catch(SocketException e) {
            if(e.SocketErrorCode!=SocketError.AccessDenied) Note("socket "+e.SocketErrorCode);
            return e.SocketErrorCode==SocketError.AccessDenied;
        }
    }
    static string Send(int port,int pid,long start,int ms,string key) {
        using(var c=new NamedPipeClientStream(".",Setup.Pipe,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification)) {
            c.Connect(4000);
            ulong now=NativeClock.Millis();
            var data=Encoding.ASCII.GetBytes("1|"+key+"|"+port+"|"+pid+"|"+start+"|"+now+"|"+(ms>0?now+(ulong)ms:0));
            c.Write(data,0,data.Length);
            byte[] input=new byte[1024];
            var read=c.BeginRead(input,0,input.Length,null,null);
            if(!read.AsyncWaitHandle.WaitOne(3200)) throw new IOException("no-answer");
            int count=c.EndRead(read);
            if(count==0) throw new IOException("empty pipe reply");
            string reply=Encoding.ASCII.GetString(input,0,count);
            c.WriteByte(6);
            string[] fields=reply.Split('|');
            if(fields.Length!=8 || fields[0]!="1" || fields[2]!="1" || fields[3]!="1" ||
               fields[4]!="1" || fields[5].Length!=64) throw new IOException("invalid reply");
            return fields[1];
        }
    }
    static int Exercise(string[] args) {
        int port=Int32.Parse(args[1]), second=Int32.Parse(args[2]), ipv6=Int32.Parse(args[3]);
        int pid=Int32.Parse(args[4]); long start=Int64.Parse(args[5]);
        var a=IPAddress.Loopback; var b=IPAddress.IPv6Loopback;
        Expect(Denied(a,port),"no pulse denies proxy");
        Expect(Denied(a,second),"independent port denied");
        if(ipv6!=0) Expect(Denied(b,ipv6),"IPv6 denied");
        if(args[0]=="--closed") return failed?1:0;
        Expect(Send(port,pid,start,2900,new string('c',64))=="BINDING","different binding rejected");
        Expect(Send(second,pid,start,2900,Key)=="BINDING","different port rejected");
        Expect(Send(port,pid,start+500,2900,Key)=="PROXY","recycled PID rejected");
        Expect(Send(port,pid,start,10000,Key)=="INVALID","long pulse rejected");
        Expect(Denied(a,port),"invalid pulses keep closed");
        Expect(Send(port,pid,start,4000,Key)=="OPEN","verified permit");
        Expect(Allowed(a,port),"approved loopback TCP succeeds");
        Expect(Denied(a,second),"other TCP port still denied");
        if(ipv6!=0) Expect(Denied(b,ipv6),"IPv6 stays closed");
        using(var udp=new UdpClient(AddressFamily.InterNetwork)) {
            udp.Client.ReceiveTimeout=400;
            try {
                udp.Connect(a,port);
                for(int i=0;i<3;i++) udp.Send(new byte[]{73},1);
                Note("UDP send queued; verify at receiver");
            } catch(SocketException e) {
                Expect(e.SocketErrorCode==SocketError.AccessDenied,"explicit UDP denial");
            }
        }
        using(var existing=Connect(a,port)) {
            Expect(Echo(existing),"initial live connection");
            Expect(Send(port,pid,start,0,Key)=="CLOSED","explicit pause");
            Expect(Denied(a,port),"new connection denied after pause");
            Expect(!Echo(existing),"established connection revoked");
        }
        Expect(Send(port,pid,start,1300,Key)=="OPEN" && Allowed(a,port),"resume");
        Thread.Sleep(1920);
        Expect(Denied(a,port),"silent monitor lease expires");
        Expect(Send(port,pid,start,4000,Key)=="OPEN" && Allowed(a,port),"recovery after expiry");
        return failed?1:0;
    }
    static bool Child(string args) {
        var start=new ProcessStartInfo(Setup.Program,args) {
            UseShellExecute=false,WorkingDirectory=Setup.Root,CreateNoWindow=true,
            RedirectStandardOutput=true,RedirectStandardError=true,WindowStyle=ProcessWindowStyle.Hidden};
        using(var p=Process.Start(start)) {
            if(!p.WaitForExit(26000)) {
                if(!p.HasExited) p.Kill();
                p.WaitForExit(4000);
                Note("child exceeded timeout");
                return false;
            }
            Note(p.StandardOutput.ReadToEnd());
            Note(p.StandardError.ReadToEnd());
            return p.ExitCode==0;
        }
    }
    static void SimulateServiceFailure() {
        // This executable is also the only lab client. Target the lab SYSTEM service process only.
        int matched=0;
        foreach(var p in Process.GetProcessesByName("IPHealthShield")) using(p) {
            string sid; long created;
            if(Identity.Inspect(p.Id,out sid,out created)!=Setup.Program || sid!="S-1-5-18" || p.SessionId!=0) continue;
            if(!SafeFiles.Names.Equals(p.MainModule.FileName,Setup.Program) || p.StartTime.ToFileTimeUtc()!=created) continue;
            p.Kill();
            if(p.WaitForExit(4000)) matched++;
        }
        Expect(matched==1,"isolated service interruption");
    }
    static int Run(bool dry) {
        var proxy=new TcpListener(IPAddress.Loopback,0);
        var wrong=new TcpListener(IPAddress.Loopback,0);
        var ipv6=new TcpListener(IPAddress.IPv6Loopback,0);
        Listen(proxy); Listen(wrong); Listen(ipv6);
        int port=((IPEndPoint)proxy.LocalEndpoint).Port;
        int second=((IPEndPoint)wrong.LocalEndpoint).Port;
        int v6=((IPEndPoint)ipv6.LocalEndpoint).Port;
        int pid=Process.GetCurrentProcess().Id;
        string sid; long ts;
        Identity.Inspect(pid,out sid,out ts);
        var server=new UdpClient(new IPEndPoint(IPAddress.Loopback,port));
        using(var client=new UdpClient(AddressFamily.InterNetwork)) {
            server.Client.ReceiveTimeout=1200;
            client.Connect(IPAddress.Loopback,port);
            client.Send(new byte[]{1},1);
            IPEndPoint peer=null;
            Expect(server.Receive(ref peer)[0]==1,"UDP positive control");
        }
        Expect(Listener.Owned(port,pid,ts/10000),"listener PID before test");
        Expect(Allowed(IPAddress.Loopback,port),"IPv4 control 1");
        Expect(Allowed(IPAddress.Loopback,second),"IPv4 control 2");
        if(!Allowed(IPAddress.IPv6Loopback,v6)) {
            Note("SKIP IPv6 live comparison: blocked before lab. Check v6 filters by readback only.");
            v6=0;
        } else Expect(true,"IPv6 control");
        var args=" "+port+" "+second+" "+v6+" "+pid+" "+(ts/10000);
        if(dry || failed) return failed?1:0;
        if(Setup.Configured() || SafeFiles.Names.Equals(SafeFiles.Image,Setup.Program))
            throw new IOException("pre-existing lab not modified");
        try {
            int rc=Setup.Install(sid,port,Key,false);
            Expect(rc==0,"test setup return "+rc);
            if(rc!=0) return 1;
            var r=Setup.Load();
            Expect(r.Rules.Count==1 && r.Rules[0].Path==Setup.Program,"exclusive scope");
            using(var readback=new Policy(r,Setup.Name)) {
                readback.Verify();
                Expect(readback.HasProvider() && readback.HasSublayer(),"IPv4 and IPv6 block readback");
            }
            Expect(Child("--exercise"+args),"functional matrix");
            // UDP send may complete before the kernel discards a datagram.
            // Compare attempted deliveries with controls on the same still-bound socket.
            using(var client=new UdpClient(AddressFamily.InterNetwork)) {
                client.Connect(IPAddress.Loopback,port);
                client.Send(new byte[]{2},1);
                IPEndPoint peer=null;
                byte[] received=server.Receive(ref peer);
                Expect(received.Length==1 && received[0]==2 && !server.Client.Poll(250000,SelectMode.SelectRead),
                    "same-port UDP absent at receiver with before/after controls");
            }
            Expect(Allowed(IPAddress.Loopback,second) && (v6==0 || Allowed(IPAddress.IPv6Loopback,v6)),"unrelated parent unaffected");
            SimulateServiceFailure();
            Expect(Child("--closed"+args),"service failure leaves blocks");
            Thread.Sleep(3500);
            using(var s=new ServiceController(Setup.Name))
                Expect(s.Status==ServiceControllerStatus.Running,"SCM automatic recovery");
            Expect(Child("--closed"+args),"restart has no stale permit");
            Expect(Setup.Install(sid,port,Key,true)==0,"idempotent repair");
            Expect(Child("--closed"+args),"repaired service remains closed");
            Expect(Setup.Remove(sid)==0,"test uninstall");
            using(var check=new Policy(r,Setup.Name))
                Expect(!check.HasProvider() && !check.HasSublayer(),"provider and sublayer gone");
            Expect(!Setup.Configured() && !Directory.Exists(Setup.Root),"no service or lab files");
        } finally {
            server.Close(); proxy.Stop(); wrong.Stop(); ipv6.Stop();
            if(Setup.Configured()) {
                try { Setup.Remove(sid); }
                catch(Exception e) { Error(e); failed=true; }
            }
            Note("CLEAN="+(!Setup.Configured() && !Directory.Exists(Setup.Root)));
        }
        Note("Parent checks "+checks);
        return failed?1:0;
    }
    public static int Main(string[] args) {
        try {
            if(args.Length==1 && args[0]=="--service") return Setup.Execute(args);
            if(args.Length==6 && (args[0]=="--exercise" || args[0]=="--closed") &&
               SafeFiles.Names.Equals(SafeFiles.Image,Setup.Program)) return Exercise(args);
            if(args.Length==1 && args[0]=="--dry") return Run(true);
            if(args.Length!=1 || args[0]!="--isolated-lab") return 2;
            if(!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) return 3;
            string file=Path.ChangeExtension(SafeFiles.Image,".result.txt");
            if(!SafeFiles.Plain(Path.GetDirectoryName(file))) return 4;
            using(var writer=new StreamWriter(new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.Read))) {
                log=writer;
                try { return Run(false); } catch(Exception e) { Error(e); return 2; }
            }
        } catch(Exception e) { Console.WriteLine(e); return 2; }
    }
}
#endif
