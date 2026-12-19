using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace IPHealth.Shield {
    internal static class NativeClock {
        [DllImport("kernel32.dll",EntryPoint="GetTickCount64")]
        public static extern ulong Millis();
    }

    // Never connect to or start the proxy. Check the loopback listener independently.
    internal static class Listener {
        [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(
            IntPtr buffer,ref int length,bool sort,int family,int kind,uint zero);
        public static bool Owned(int port,int expected,long started) {
            if(port<=0 || port>65535 || expected<=4 || started<=0) return false;
            int n=0;
            // TCP_TABLE_OWNER_PID_LISTENER, IPv4. Only a unique applicable listener is allowed.
            if(GetExtendedTcpTable(IntPtr.Zero,ref n,false,2,3,0)!=122 || n<4 || n>8388608) return false;
            IntPtr p=Marshal.AllocHGlobal(n);
            try {
                if(GetExtendedTcpTable(p,ref n,false,2,3,0)!=0) return false;
                int count=Marshal.ReadInt32(p),hit=0;
                if(count<0 || count>(n-4)/24) return false;
                for(int i=0;i<count;i++) {
                    int offset=4+24*i;
                    int address=Marshal.ReadInt32(p,offset+4);
                    if(address!=0 && address!=0x0100007f) continue;
                    if((ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(p,offset+8))!=port) continue;
                    if(Marshal.ReadInt32(p,offset+20)!=expected) return false;
                    hit++;
                }
                if(hit!=1) return false;
                string sid; long ts;
                return Identity.Inspect(expected,out sid,out ts)!=null && Math.Abs(ts/10000-started)<=1;
            } finally { Marshal.FreeHGlobal(p); }
        }
    }

    internal sealed class Pulse {
        public int Pid;
        public long Started;
        public ulong Until;
        public string Problem;
        public volatile string Result;
        public readonly ManualResetEventSlim Done=new ManualResetEventSlim(false);

        static readonly Regex Wire=new Regex(@"\A1\|([0-9a-f]{64})\|([0-9]{1,5})\|([0-9]{1,10})\|([0-9]{1,15})\|([0-9]{1,16})\|([0-9]{1,16})\z",RegexOptions.CultureInvariant);
        public static Pulse Parse(string data,Registration r,ulong now) {
            var v=new Pulse{Problem="INVALID"};
            if(data==null || data.Length>176) return v;
            Match m=Wire.Match(data);
            int port;
            ulong sent,until;
            if(!m.Success || !Int32.TryParse(m.Groups[2].Value,out port) ||
               !Int32.TryParse(m.Groups[3].Value,out v.Pid) ||
               !Int64.TryParse(m.Groups[4].Value,out v.Started) ||
               !UInt64.TryParse(m.Groups[5].Value,out sent) ||
               !UInt64.TryParse(m.Groups[6].Value,out until)) return v;
            if(m.Groups[1].Value!=r.Binding || port!=r.Port) { v.Problem="BINDING"; return v; }
            if(sent>now || now-sent>1500 || until>sent+4000) return v;
            if(until==0) { v.Problem="CLOSED"; return v; }
            if(until<=now || v.Pid<=4 || v.Started<=0) return v;
            v.Until=until;
            v.Problem=null;
            return v;
        }
        public bool Live(ulong now) { return Problem==null && now<Until && Until-now<=4000; }
    }

    internal sealed class Channel : IDisposable {
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetNamedPipeClientProcessId(SafePipeHandle h,out int pid);
        readonly Registration reg;
        readonly Thread listener;
        readonly AutoResetEvent wake;
        readonly PipeSecurity acl;
        volatile bool stopped;
        volatile NamedPipeServerStream stream;
        Pulse mailbox;
        long lastStart;
        int lastPid;
        public Channel(Registration r,AutoResetEvent signal) {
            reg=r; wake=signal;
            acl=new PipeSecurity();
            acl.SetAccessRuleProtection(true,false);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),
                PipeAccessRights.FullControl,AccessControlType.Allow));
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(reg.Sid),
                PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,AccessControlType.Allow));
#if CHANNEL_TEST
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(reg.Sid),
                PipeAccessRights.FullControl,AccessControlType.Allow));
#endif
            // No remote token may use this endpoint.
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),
                PipeAccessRights.FullControl,AccessControlType.Deny));
            listener=new Thread(Serve){IsBackground=true,Name="Claude protection – local updates"};
            listener.Start();
        }
        public Pulse Take() { return Interlocked.Exchange(ref mailbox,null); }
        bool Client(NamedPipeServerStream pipe) {
            int pid; string sid; long start;
            if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out pid)) return false;
            string path=Identity.Inspect(pid,out sid,out start);
            if(sid!=reg.Sid || !SafeFiles.Names.Equals(path,Setup.Client(reg))) return false;
            if(pid!=lastPid || start!=lastStart) {
                if(SafeFiles.Digest(path)!=reg.ClientHash) return false;
                lastPid=pid; lastStart=start;
            }
            return true;
        }
        void Handle(NamedPipeServerStream p) {
            if(!Client(p)) throw new InvalidDataException("client");
            var buffer=new byte[192];
            IAsyncResult read=p.BeginRead(buffer,0,buffer.Length,null,null);
            int len;
            using(var ev=read.AsyncWaitHandle) {
                if(!ev.WaitOne(500)) return;
                len=p.EndRead(read);
            }
            if(len==0 || !p.IsMessageComplete) throw new InvalidDataException("length");
            var message=Pulse.Parse(Encoding.ASCII.GetString(buffer,0,len),reg,NativeClock.Millis());
            Interlocked.Exchange(ref mailbox,message);
            wake.Set();
            if(!message.Done.Wait(1250) || message.Result==null) return;
            byte[] send=Encoding.ASCII.GetBytes(message.Result);
            IAsyncResult write=p.BeginWrite(send,0,send.Length,null,null);
            using(var ev=write.AsyncWaitHandle) {
                if(!ev.WaitOne(400)) return;
                p.EndWrite(write);
            }
            // The client confirms receipt so Disconnect never drops a successful reply.
            var ack=p.BeginRead(buffer,0,1,null,null);
            using(var ev=ack.AsyncWaitHandle) {
                if(!ev.WaitOne(250)) return;
                p.EndRead(ack);
            }
        }
        void Serve() {
            while(!stopped) {
                try {
                    using(var p=new NamedPipeServerStream(Setup.Pipe,PipeDirection.InOut,1,
                        PipeTransmissionMode.Message,PipeOptions.Asynchronous,512,1024,acl)) {
                        stream=p;
                        while(!stopped) {
                            p.WaitForConnection();
                            try { Handle(p); }
                            finally { if(p.IsConnected) p.Disconnect(); }
                        }
                    }
                } catch(Exception ex) {
#if CHANNEL_TEST
                    if(!stopped) Console.WriteLine("Pipe: "+ex);
#endif
                    GC.KeepAlive(ex);
                    if(!stopped) Thread.Sleep(100);
                }
                finally { stream=null; }
            }
        }
        public void Dispose() {
            stopped=true;
            var p=stream;
            if(p!=null) p.Dispose();
            listener.Join(1600);
        }
    }
}
