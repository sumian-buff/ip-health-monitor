using System;
using System.IO;
using System.Diagnostics;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace IPHealth.Shield {
    internal static class SafeFiles {
        public static readonly StringComparer Names=StringComparer.OrdinalIgnoreCase;
        public static string PF { get { return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles); } }
        public static string Local(string profile) { return Path.Combine(profile,@"AppData\Local"); }
        public static bool Plain(string file) {
            if(String.IsNullOrEmpty(file) || !Regex.IsMatch(file,@"^[A-Za-z]:\\") ||
               file.IndexOf(':',2)>=0 || !Names.Equals(Path.GetFullPath(file),file) ||
               new DriveInfo(Path.GetPathRoot(file)).DriveType!=DriveType.Fixed) return false;
            for(string p=file;p!=null;p=Path.GetDirectoryName(p))
                if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0) return false;
            return true;
        }
        public static string Digest(string file) {
            if(!Plain(file)) throw new IOException("non-local");
            using(var f=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var sha=SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(f)).Replace("-","").ToLowerInvariant();
        }
        public static string Owner { get { using(var id=WindowsIdentity.GetCurrent()) return id.User.Value; } }
        public static string Image { get { return System.Reflection.Assembly.GetExecutingAssembly().Location; } }
    }

    internal static class Identity {
        [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h,int flags,StringBuilder name,ref int n);
        [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr handle);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr h,out long created,out long end,out long kernel,out long user);
        public static string Inspect(int pid,out string sid,out long created) {
            sid=null; created=0;
            IntPtr h=OpenProcess(0x1000,false,pid);
            if(h==IntPtr.Zero) return null;
            try {
                IntPtr t;
                if(!OpenProcessToken(h,8,out t)) return null;
                try { using(var owner=new WindowsIdentity(t)) sid=owner.User.Value; }
                finally { CloseHandle(t); }
                int len=32768; long end,k,u;
                var name=new StringBuilder(len);
                if(!QueryFullProcessImageName(h,0,name,ref len) ||
                   !GetProcessTimes(h,out created,out end,out k,out u) || end!=0) return null;
                return name.ToString();
            } finally { CloseHandle(h); }
        }
    }

    internal static class Signature {
        [DllImport("wintrust.dll",ExactSpelling=true)]
        static extern int WinVerifyTrust(IntPtr owner,ref Guid action,ref Trust data);
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
        struct FileInfoTrust {public int len;[MarshalAs(UnmanagedType.LPWStr)]public string filename;public IntPtr handle,subject;}
        [StructLayout(LayoutKind.Sequential)]
        struct Trust {
            public int len;public IntPtr policy,sip;public int ui,revoke,choice;public IntPtr info;
            public int action;public IntPtr state,url;public int flags,context;public IntPtr sig;
        }
        public static bool Vendor(string file) {
            if(!SafeFiles.Plain(file)) return false;
            // Cache-only trust. Keep the same local file open throughout both checks.
            using(var f=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                if(f.Length<1024 || f.Length>1024L*1024*1024) return false;
                var info=new FileInfoTrust{len=Marshal.SizeOf(typeof(FileInfoTrust)),filename=file,handle=f.SafeFileHandle.DangerousGetHandle()};
                IntPtr pointer=Marshal.AllocHGlobal(info.len);
                Marshal.StructureToPtr(info,pointer,false);
                try {
                    var data=new Trust{len=Marshal.SizeOf(typeof(Trust)),ui=2,choice=1,info=pointer,flags=0x1000|0x10};
                    Guid verify=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                    if(WinVerifyTrust(new IntPtr(-1),ref verify,ref data)!=0) return false;
                    var cert=new X509Certificate2(X509Certificate.CreateFromSignedFile(file));
                    try {
                        string publisher=cert.GetNameInfo(X509NameType.SimpleName,false);
                        return new[]{"Anthropic","Anthropic, PBC","Anthropic PBC"}.Contains(publisher,SafeFiles.Names);
                    } finally { cert.Reset(); }
                } finally {
                    Marshal.DestroyStructure(pointer,typeof(FileInfoTrust));
                    Marshal.FreeHGlobal(pointer);
                }
            }
        }
    }

    // Only searches fixed product directories. There is no caller-supplied path or command.
    internal sealed class Targets {
        public readonly HashSet<string> Apps=new HashSet<string>(SafeFiles.Names);
        public readonly List<string> Cli=new List<string>();
        public int MainCount,DesktopCount,Rejected;
        public bool Running,Uncovered;
        public string Stamp { get { return String.Join("|",Apps.OrderBy(x=>x,SafeFiles.Names)); } }
        static IEnumerable<string> Folders(string root,string expression,string filter) {
            if(!Directory.Exists(root) || !SafeFiles.Plain(root)) yield break;
            int seen=0;
            foreach(string p in Directory.EnumerateDirectories(root,filter,SearchOption.TopDirectoryOnly)) {
                if(++seen>128) throw new IOException("inventory-size");
                if(Regex.IsMatch(Path.GetFileName(p),expression,RegexOptions.CultureInvariant|RegexOptions.IgnoreCase) &&
                   SafeFiles.Plain(p)) yield return p;
            }
        }
        void Add(string path,bool desktop,bool cli,bool main,Func<string,bool> verify) {
            if(Apps.Contains(path) || !File.Exists(path)) return;
            try {
                if(!SafeFiles.Plain(path) || !verify(path)) { Rejected++; return; }
                if(Apps.Count>=256) throw new InvalidDataException("inventory-size");
                Apps.Add(path);
                if(main) MainCount++;
                if(cli) Cli.Add(path);
                if(desktop) DesktopCount++;
            } catch(UnauthorizedAccessException) { Rejected++; }
              catch(IOException) { Rejected++; }
        }
        void Desktop(string root,Func<string,bool> verify) {
            string main=Path.Combine(root,"claude.exe");
            Add(main,true,false,true,verify);
            if(!Apps.Contains(main)) return;
            foreach(string sub in new[]{@"resources\chrome-native-host.exe",@"resources\claude-ssh-askpass.exe",
                @"resources\claude-ssh-broker.exe",@"resources\claude-ssh-proxy.exe",
                @"resources\app.asar.unpacked\resources\github-mcp\github-mcp-server.exe"})
                Add(Path.Combine(root,sub),false,false,false,verify);
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern int GetPackagesByPackageFamily(string family,ref int count,IntPtr names,ref int chars,IntPtr buffer);
        static IEnumerable<string> Packages(string pf) {
            const string pattern=@"^Claude_\d{1,8}(\.\d{1,8}){2,3}_x64__pzs8sxrjxfjjc$";
            string root=Path.Combine(pf,"WindowsApps");
            try { return Folders(root,pattern,"Claude_*_x64__pzs8sxrjxfjjc").ToArray(); }
            catch(UnauthorizedAccessException) {
                // A standard account may read its own package but cannot enumerate WindowsApps.
                if(!SafeFiles.Names.Equals(pf,SafeFiles.PF)) throw;
                if(SafeFiles.Owner=="S-1-5-18") throw;
            }
            const string family="Claude_pzs8sxrjxfjjc";
            int count=0,chars=0;
            var found=new List<string>();
            int rc=GetPackagesByPackageFamily(family,ref count,IntPtr.Zero,ref chars,IntPtr.Zero);
            if(rc==0 && count==0) return found;
            if(rc!=122 || count<1 || count>32 || chars<=0 || chars>65535) throw new IOException("packages");
            using(var mem=new Arena()) {
                var names=mem.Reserve(IntPtr.Size*count);
                var data=mem.Reserve(chars*2);
                if(GetPackagesByPackageFamily(family,ref count,names,ref chars,data)!=0) throw new IOException("packages");
                for(int i=0;i<count;i++) {
                    string name=Marshal.PtrToStringUni(Marshal.ReadIntPtr(names,i*IntPtr.Size));
                    if(Regex.IsMatch(name,pattern,RegexOptions.IgnoreCase|RegexOptions.CultureInvariant))
                        found.Add(Path.Combine(root,name));
                }
            }
            return found;
        }
        internal static Targets Discover(string profile,string pf,Func<string,bool> verify) {
            var t=new Targets();
            string local=SafeFiles.Local(profile);
            foreach(var file in new[]{Path.Combine(profile,@".local\bin\claude.exe"),
                   Path.Combine(local,@"Programs\claude\claude.exe"),Path.Combine(pf,@"claude\claude.exe")})
                t.Add(file,false,true,true,verify);
            foreach(string dir in Packages(pf))
                t.Desktop(Path.Combine(dir,"app"),verify);
            const string ver=@"^\d+(\.\d+){1,3}$";
            foreach(string dir in Folders(Path.Combine(local,"AnthropicClaude"),@"^app-\d+(\.\d+){1,3}$","app-*"))
                t.Desktop(dir,verify);
            foreach(string dir in Folders(Path.Combine(local,"Claude"),@"^app-\d+(\.\d+){1,3}$","app-*"))
                t.Desktop(dir,verify);
            foreach(string dir in Folders(Path.Combine(local,@"Claude-Data\claude_pzs8sxrjxfjjc\claude-code"),ver,"*")) {
                t.Add(Path.Combine(dir,"claude.exe"),false,false,true,verify);
                foreach(string build in Folders(dir,@"^[0-9a-f]{8,64}$","*"))
                    t.Add(Path.Combine(build,"claude.exe"),false,false,true,verify);
            }
            foreach(string dir in Folders(Path.Combine(local,@"Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude-NativeHost"),ver,"*"))
                t.Add(Path.Combine(dir,"chrome-native-host.exe"),false,false,false,verify);
            return t;
        }

        internal static Targets Scan(Registration reg,Func<string,bool> verify) {
#if SHIELD_TEST
            return Lab.TargetsForTest(reg);
#else
            return Discover(reg.Profile,SafeFiles.PF,verify);
#endif
        }
        public void Processes(string owner) {
            Running=Uncovered=false;
#if SHIELD_TEST
            Running=true;
#else
            foreach(var p in Process.GetProcessesByName("claude")) using(p) {
                try {
                    string sid; long created;
                    string file=Identity.Inspect(p.Id,out sid,out created);
                    if(file==null) { if(!p.HasExited) Uncovered=true; continue; }
                    if(sid!=owner) continue;
                    if(!Apps.Contains(file)) Uncovered=true;
                    else Running=true;
                } catch(InvalidOperationException) { }
                  catch(System.ComponentModel.Win32Exception) { Uncovered=true; }
            }
#endif
        }
    }

    // Bound the cost of rescans. A file change also invalidates the cached signature.
    internal sealed class Verification {
        readonly Dictionary<string,Tuple<long,long,long,bool>> cache=new Dictionary<string,Tuple<long,long,long,bool>>(SafeFiles.Names);
        public bool Verify(string file) {
            var fi=new FileInfo(file);
            long stamp=fi.LastWriteTimeUtc.Ticks;
            long now=(long)NativeClock.Millis();
            Tuple<long,long,long,bool> seen;
            if(cache.TryGetValue(file,out seen) && seen.Item1==stamp && seen.Item2==fi.Length &&
               now>=seen.Item3 && now-seen.Item3<60000) return seen.Item4;
            bool good=Signature.Vendor(file);
            if(cache.Count>=512) cache.Clear();
            cache[file]=Tuple.Create(stamp,fi.Length,now,good);
            return good;
        }
    }
}
