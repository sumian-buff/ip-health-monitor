using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

[assembly: AssemblyProduct("IP 健康监测")]
[assembly: AssemblyTitle("IP 健康监测 · Claude 网络保护")]
[assembly: AssemblyVersion("4.1.0.0")]
[assembly: AssemblyFileVersion("4.1.0.0")]

namespace IPHealth.Shield {
    internal static class Setup {
#if CHANNEL_TEST
        public const string Name="IPHealthShield41LocalChannelTest";
#elif SHIELD_TEST
        public const string Name="IPHealthShield41IsolatedLab";
#else
        public const string Name="IPHealthClaudeShield41";
#endif
        public const string Pipe=Name+".Local.1";
        public const string Version="4.1.0";
        public static readonly string Root=Path.Combine(SafeFiles.PF,Name);
        public static readonly string Program=Path.Combine(Root,"IPHealthShield.exe");
        static readonly string Record=Path.Combine(Root,"owner.json");
        static readonly string Command="\""+Program+"\" --service";
        static readonly string ServiceKey=@"SYSTEM\CurrentControlSet\Services\"+Name;
        static readonly SecurityIdentifier Admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        static readonly SecurityIdentifier SystemSid=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);

        public static string Client(Registration reg) {
#if CHANNEL_TEST
            return reg.Profile??SafeFiles.Image; // Test-only client identified by the fixture's peer PID.
#elif SHIELD_TEST
            return Program;
#else
            return Path.Combine(SafeFiles.Local(reg.Profile),@"Programs\IPHealthMonitor",Version,"IPHealthMonitor.exe");
#endif
        }
        public static bool LegacyExists() {
#if SHIELD_TEST
            return false;
#else
            return Directory.Exists(Path.Combine(SafeFiles.PF,"ClaudeNetworkGuard"));
#endif
        }
        static bool Admin() {
            using(var me=WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator);
        }
        static void Check(bool ok) { if(!ok) throw new InvalidDataException("shield-owner"); }
        static DirectorySecurity Acl() {
            var a=new DirectorySecurity();
            a.SetAccessRuleProtection(true,false);
            a.SetOwner(Admins);
            foreach(var s in new[]{SystemSid,Admins}) a.AddAccessRule(new FileSystemAccessRule(
                s,FileSystemRights.FullControl,InheritanceFlags.ObjectInherit|InheritanceFlags.ContainerInherit,
                PropagationFlags.None,AccessControlType.Allow));
            return a;
        }
        static void ValidateDirectory() {
            Check(SafeFiles.Plain(Root));
            var acl=Directory.GetAccessControl(Root);
            var owner=(SecurityIdentifier)acl.GetOwner(typeof(SecurityIdentifier));
            Check(acl.AreAccessRulesProtected && (owner.Equals(Admins)||owner.Equals(SystemSid)));
            foreach(FileSystemAccessRule ace in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
                Check(ace.IdentityReference.Equals(Admins)||ace.IdentityReference.Equals(SystemSid));
        }
        static bool Hex(string s) { return s!=null && Regex.IsMatch(s,@"\A[0-9a-f]{64}\z"); }
        internal static Registration Load() {
            ValidateDirectory();
            Check(SafeFiles.Plain(Record) && new FileInfo(Record).Length<2000000);
            var r=new JavaScriptSerializer().Deserialize<Registration>(File.ReadAllText(Record,Encoding.UTF8));
            Check(r!=null && r.Sid==new SecurityIdentifier(r.Sid).Value && Hex(r.Binding) && Hex(r.ClientHash) &&
                r.Port>0 && r.Port<=65535 && r.Rules!=null && r.Rules.Count<=512 &&
                Regex.IsMatch(r.Profile,@"^[A-Za-z]:\\") && r.Profile.IndexOf(':',2)<0 &&
                Path.GetFullPath(r.Profile)==r.Profile && Guid.ParseExact(r.Instance,"N")!=Guid.Empty);
            var ids=new HashSet<string>();
            foreach(var entry in r.Rules) {
                byte[] b=Convert.FromBase64String(entry.Id);
                Check(b.Length>=4 && b.Length<=65536 && ids.Add(entry.Id));
            }
            return r;
        }
        internal static void Save(Registration r) {
            ValidateDirectory();
            string text=new JavaScriptSerializer().Serialize(r);
            if(File.Exists(Record) && SafeFiles.Plain(Record) && File.ReadAllText(Record,Encoding.UTF8)==text) return;
            string stage=Record+".new";
            if(File.Exists(stage)) { Check(SafeFiles.Plain(stage)); File.Delete(stage); }
            using(var f=new FileStream(stage,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                var data=Encoding.UTF8.GetBytes(text);
                f.Write(data,0,data.Length); f.Flush(true);
            }
            if(File.Exists(Record)) { Check(SafeFiles.Plain(Record)); File.Replace(stage,Record,null); }
            else File.Move(stage,Record);
        }

        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern IntPtr OpenSCManager(string server,string db,uint rights);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern IntPtr CreateService(IntPtr scm,string name,string display,uint access,uint type,uint start,
            uint error,string path,string loadOrder,IntPtr tag,string dependencies,string account,string password);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern IntPtr OpenService(IntPtr scm,string name,uint rights);
        [DllImport("advapi32.dll",SetLastError=true)]
        static extern bool DeleteService(IntPtr h);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool ChangeServiceConfig2(IntPtr h,uint level,IntPtr data);
        [StructLayout(LayoutKind.Sequential)]
        struct FailureActions { public uint reset; public IntPtr msg,command; public uint count; public IntPtr actions; }
        static bool Registered() {
            using(var k=Registry.LocalMachine.OpenSubKey(ServiceKey)) {
                if(k==null) return false;
                Check(SafeFiles.Names.Equals(k.GetValue("ImagePath") as string,Command) &&
                    SafeFiles.Names.Equals(k.GetValue("ObjectName") as string,"LocalSystem") &&
                    Convert.ToInt32(k.GetValue("Type"))==16);
                return true;
            }
        }
        static void Register() {
            IntPtr scm=OpenSCManager(null,null,3);
            Check(scm!=IntPtr.Zero);
            try {
                IntPtr service=CreateService(scm,Name,"IP Health | Claude network protection ("+Name+")",
                    0x12,16,2,1,Command,null,IntPtr.Zero,"BFE\0\0",null,null);
                Check(service!=IntPtr.Zero);
                try {
                    using(var a=new Arena()) {
                        // Bound crash recovery. A stopped service never supplies a permit.
                        int[] retry={1,2500,1,10000,1,30000,0,0};
                        IntPtr entries=a.Reserve(32);
                        Marshal.Copy(retry,0,entries,retry.Length);
                        Check(ChangeServiceConfig2(service,2,a.Put(new FailureActions{
                            reset=86400,count=4,actions=entries})));
                    }
                } finally { CloseServiceHandle(service); }
            } finally { CloseServiceHandle(scm); }
            Check(Registered());
        }
        static void Start() {
            Check(Registered());
            using(var svc=new ServiceController(Name)) {
                svc.Start();
                svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(32));
            }
        }
        static void Stop() {
            if(!Registered()) return;
            using(var svc=new ServiceController(Name)) {
                if(svc.Status==ServiceControllerStatus.StartPending)
                    svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(30));
                if(svc.Status==ServiceControllerStatus.Running) svc.Stop();
                svc.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(12));
            }
        }
        static void Unregister() {
            if(!Registered()) return;
            IntPtr scm=OpenSCManager(null,null,1);
            Check(scm!=IntPtr.Zero);
            try {
                IntPtr svc=OpenService(scm,Name,0x10000);
                Check(svc!=IntPtr.Zero);
                try { Check(DeleteService(svc)); }
                finally { CloseServiceHandle(svc); }
            } finally { CloseServiceHandle(scm); }
            for(int i=0;i<60 && Registered();i++) Thread.Sleep(100);
            Check(!Registered());
        }
        static void ClearFiles() {
            ValidateDirectory();
            foreach(string path in new[]{Program,Record+".new",Record}) if(File.Exists(path)) {
                Check(SafeFiles.Plain(path));
                for(int i=0;;i++) {
                    try { File.Delete(path); break; }
                    catch(IOException) { if(i>=50) throw; Thread.Sleep(100); }
                }
            }
            Directory.Delete(Root,false);
        }
        static void Undo(Registration r) {
            Stop();
            using(var policy=new Policy(r,Name)) policy.Remove();
            Unregister();
            ClearFiles();
        }
        public static bool Configured() { return Registered() || Directory.Exists(Root); }
        internal static int Remove(string sid) {
            if(sid!=SafeFiles.Owner || !Admin()) return 10;
            if(!Configured()) return 0;
            var r=Load();
            if(r.Sid!=sid) return 12;
            Undo(r);
            return 0;
        }

        internal static int Install(string sid,int port,string binding,bool repair) {
            if(!Admin() || sid!=SafeFiles.Owner) return 10;
            if(LegacyExists()) return 11;
            if(!Hex(binding) || port<1 || port>65535) return 13;
            if(Configured()!=repair) return 12;
            var r=new Registration{
                Instance=Guid.NewGuid().ToString("N"),Port=port,Sid=sid,Binding=binding,
                Profile=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Rules=new List<AppRule>()};
            Check(SafeFiles.Plain(r.Profile));
#if SHIELD_TEST
            r.ClientHash=SafeFiles.Digest(SafeFiles.Image);
#else
            Check(SafeFiles.Names.Equals(Path.GetDirectoryName(SafeFiles.Image),
                    Path.Combine(Path.GetDirectoryName(Client(r)),"_internal")));
            Check(FileVersionInfo.GetVersionInfo(Client(r)).ProductVersion==Version);
            r.ClientHash=SafeFiles.Digest(Client(r));
#endif
            var inventory=Targets.Scan(r,Signature.Vendor);
            if(inventory.MainCount==0) return inventory.Rejected>0?15:14;
            if(inventory.Rejected>0) return 15;
            bool brandNew=!repair;
            if(repair) {
                var old=Load();
                if(old.Sid!=sid || !SafeFiles.Names.Equals(old.Profile,r.Profile)) return 12;
                Check(SafeFiles.Digest(Program)==SafeFiles.Digest(SafeFiles.Image));
                r.Instance=old.Instance; r.Rules=old.Rules;
                Stop();
            } else {
                Check(SafeFiles.Plain(SafeFiles.PF));
                Directory.CreateDirectory(Root,Acl());
                ValidateDirectory();
            }
            try {
                Save(r);
                if(brandNew) {
                    File.Copy(SafeFiles.Image,Program,false);
                    Check(SafeFiles.Digest(Program)==SafeFiles.Digest(SafeFiles.Image));
                }
                if(!Registered()) Register();
                using(var policy=new Policy(r,Name)) policy.Reconcile(inventory.Apps,()=>Save(r));
                Start();
                return 0;
            } catch(Exception failure) {
#if SHIELD_TEST
                Lab.Error(failure);
#endif
                GC.KeepAlive(failure);
                if(brandNew) {
                    try { Undo(r); } catch { return 17; }
                    return 16;
                }
                return 17;
            }
        }
        internal static int Execute(string[] args) {
            if(args.Length==1 && args[0]=="--service" && SafeFiles.Owner==SystemSid.Value &&
               SafeFiles.Names.Equals(Program,SafeFiles.Image) && Registered()) {
                ServiceBase.Run(new ProtectionService());
                return 0;
            }
            if(!Admin()) return 10;
            // The lock lives inside the protected Program Files parent.
            string operationLock=Path.Combine(SafeFiles.PF,Name+".setup-lock");
            if(File.Exists(operationLock)) return 18;
            using(var held=new FileStream(operationLock,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None,
                      128,FileOptions.DeleteOnClose)) {
                if(args.Length==2 && args[0]=="--remove") return Remove(args[1]);
                int port;
                if(args.Length==4 && (args[0]=="--enable" || args[0]=="--repair") &&
                   Int32.TryParse(args[2],out port)) return Install(args[1],port,args[3],args[0]=="--repair");
                return 13;
            }
        }
        public static int Main(string[] args) {
            try { return Execute(args); }
            catch { return 19; }
        }
    }
}
