using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace IPHealth.Shield {
    internal sealed class ProtectionService : ServiceBase {
        readonly AutoResetEvent wake=new AutoResetEvent(false);
        readonly ManualResetEvent initialized=new ManualResetEvent(false);
        readonly Verification trust=new Verification();
        volatile bool stop,started,changed;
        Thread worker;
        long deadline;
        public ProtectionService() {
            ServiceName=Setup.Name;
            AutoLog=false;
            CanHandlePowerEvent=true;
            CanShutdown=true;
            CanHandleSessionChangeEvent=true;
        }
        protected override void OnStart(string[] args) {
            RequestAdditionalTime(30000);
            worker=new Thread(Work){IsBackground=true,Name="IP Health protection"};
            worker.Start();
            if(!initialized.WaitOne(24000) || !started) {
                stop=true; wake.Set();
                throw new InvalidOperationException("not-ready");
            }
        }
        protected override void OnStop() {
            stop=true;
            wake.Set();
            if(worker!=null && !worker.Join(4800)) Environment.Exit(21);
        }
        protected override void OnShutdown() { OnStop(); }
        protected override bool OnPowerEvent(PowerBroadcastStatus value) {
            changed=true; wake.Set(); return true;
        }
        protected override void OnSessionChange(SessionChangeDescription value) { changed=true; wake.Set(); }
        void Watch() {
            // An independent backstop for a stalled scan, WFP call or user-mode worker.
            // Closing the owning process closes its dynamic WFP session.
            while(!stop || Interlocked.Read(ref deadline)>0) {
                long due=Interlocked.Read(ref deadline);
                if(due!=0 && (long)NativeClock.Millis()>due+700 && due==Interlocked.Read(ref deadline))
                    Environment.Exit(22);
                Thread.Sleep(100);
            }
        }
        static string PathKey(string path) {
            using(var sha=SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(path.ToUpperInvariant()))).Replace("-","").ToLowerInvariant();
        }
        static string Reply(string state,Targets scan,Policy rules,ulong expiry) {
            string keys=String.Join(",",scan.Cli.Select(PathKey));
            return String.Format(CultureInfo.InvariantCulture,"1|{0}|{1}|{2}|{3}|{4}|{5}|{6}",
                state,rules.Count,scan.DesktopCount,scan.Running?1:0,keys,expiry,scan.Rejected);
        }
        void Work() {
            try {
                Registration reg=Setup.Load();
                new Thread(Watch){IsBackground=true,Name="IP Health lease deadline"}.Start();
                using(var policy=new Policy(reg,Setup.Name)) {
                    Targets scan=Targets.Scan(reg,trust.Verify);
                    policy.Reconcile(scan.Apps,()=>Setup.Save(reg));
                    using(var channel=new Channel(reg,wake)) {
                        started=true;
                        initialized.Set();
                        ulong inventory=0,processes=0,verifyAt=0;
                        Pulse grant=null;
                        while(!stop) {
                            Pulse request=channel.Take();
                            if(request!=null) grant=request;
                            ulong now=NativeClock.Millis();
                            if(changed) {
                                changed=false;
                                grant=null;
                                inventory=processes=0;
                            }
                            if(grant==null || !grant.Live(now)) {
                                policy.Close();
                                Interlocked.Exchange(ref deadline,0);
                            }
                            if(now>=inventory) {
                                var next=Targets.Scan(reg,trust.Verify);
                                if(next.Stamp!=scan.Stamp) {
                                    policy.Close();
                                    Interlocked.Exchange(ref deadline,0);
                                    grant=null;
                                    policy.Reconcile(next.Apps,()=>Setup.Save(reg));
                                }
                                scan=next;
                                inventory=now+5000;
                                processes=0;
                            }
                            if(now>=processes) {
                                scan.Processes(reg.Sid);
                                if(scan.Uncovered) inventory=Math.Min(inventory,now+1100);
                                processes=now+1000;
                            }
                            if(now>=verifyAt) {
                                policy.Verify();
                                verifyAt=now+2000;
                            }
                            string reason=null;
                            if(Setup.LegacyExists()) reason="CONFLICT";
                            else if(scan.Uncovered || scan.Rejected!=0) reason="UNCOVERED";
                            else if(scan.MainCount==0) reason="MISSING";
                            else if(grant==null) reason="CLOSED";
                            else if(grant.Problem!=null) reason=grant.Problem;
                            else if(!grant.Live(NativeClock.Millis()) || changed) reason="CLOSED";
                            else if(!Listener.Owned(reg.Port,grant.Pid,grant.Started)) reason="PROXY";
                            if(reason==null) {
                                Interlocked.Exchange(ref deadline,(long)grant.Until);
                                policy.Grant();
                                if(!grant.Live(NativeClock.Millis()) || changed) reason="CLOSED";
                            }
                            if(reason!=null) {
                                policy.Close();
                                Interlocked.Exchange(ref deadline,0);
                                grant=null;
                            }
                            if(request!=null) {
                                request.Result=Reply(reason??"OPEN",scan,policy,policy.Open?grant.Until:0UL);
                                request.Done.Set();
                            }
                            wake.WaitOne(200);
                        }
                        policy.Close();
                        Interlocked.Exchange(ref deadline,0);
                    }
                }
            } catch(Exception) {
                initialized.Set();
                if(started && !stop) Environment.Exit(23);
            }
        }
    }
}
