#if CHANNEL_TEST
using IPHealth.Shield;
using System;
using System.IO;
using System.IO.Pipes;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Security.Principal;
using System.Text;

internal static class ChannelCheck {
    static string key=new string('c',64);
    static AutoResetEvent wake=new AutoResetEvent(false);
    static volatile bool done;
    // This fixture checks actual Python <-> .NET serialization and local process identity.
    // There is deliberately no WFP policy or service in this branch.
    static int Interop(int pid,int port) {
        long started; string sid;
        string file=Identity.Inspect(pid,out sid,out started);
        if(file==null || sid!=SafeFiles.Owner) return 2;
        var reg=new Registration { Sid=sid,Profile=file,ClientHash=SafeFiles.Digest(file),
            Binding=key,Port=port };
        int grants=0;
        using(var server=new Channel(reg,wake)) {
            Console.WriteLine("READY");
            for(int i=0;i<300;i++) {
                if(!wake.WaitOne(8000)) return 3;
                var msg=server.Take();
                if(msg==null) return 4;
                string reason=msg.Problem;
                if(reason==null && !msg.Live(NativeClock.Millis()))reason="CLOSED";
                if(reason==null && !Listener.Owned(port,msg.Pid,msg.Started)) reason="PROXY";
                if(reason==null) grants++;
                msg.Result="1|"+(reason??"OPEN")+"|2|1|1|"+new string('a',64)+"|"+
                    (reason==null?msg.Until.ToString():"0")+"|0";
                msg.Done.Set();
            }
            // Keep the final stream alive until its peer has seen the result.
            if(Console.ReadLine()!="DONE") return 5;
        }
        Console.WriteLine("Round trips 300, verified permits "+grants);
        return grants==240?0:6;
    }
    static void TestExchange(int n) {
        using(var c=new NamedPipeClientStream(".",Setup.Pipe,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification)) {
            c.Connect(3000);
            ulong sent=NativeClock.Millis();
            var data=Encoding.ASCII.GetBytes("1|"+key+"|3128|992|1234|"+sent+"|"+(sent+3500));
            c.Write(data,0,data.Length);
            byte[] input=new byte[1024];
            int bytes=c.Read(input,0,input.Length);
            if(bytes==0 || Encoding.ASCII.GetString(input,0,bytes)!="READY"+n) throw new IOException("query "+n+" bytes "+bytes);
            c.WriteByte(6);
        }
    }
    public static int Main(string[] args) {
        try {
            if(args.Length==2) return Interop(Int32.Parse(args[0]),Int32.Parse(args[1]));
            if(args.Length!=0) return 2;
            var reg=new Registration {Sid=SafeFiles.Owner,ClientHash=SafeFiles.Digest(SafeFiles.Image),
                Binding=key,Port=3128};
            using(var channel=new Channel(reg,wake)) {
                int num=0;
                Thread t=new Thread((ThreadStart)delegate {
                    while(!done) {
                        if(!wake.WaitOne(100))continue;
                        var v=channel.Take();
                        if(v==null)continue;
                        v.Result=v.Live(NativeClock.Millis())?"READY"+num:"INVALID";
                        num++;
                        v.Done.Set();
                    }
                }){IsBackground=true};
                t.Start();
                for(int i=0;i<300;i++) TestExchange(i);
                done=true; t.Join(500);
                Console.WriteLine("Local authenticated exchanges "+num);
                return num==300?0:1;
            }
        } catch(Exception e) { Console.WriteLine(e); return 1; }
    }
}
#endif
