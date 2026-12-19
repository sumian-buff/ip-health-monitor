// Side-by-side update for the published RC3. The schema and user database are unchanged.
using System;
using System.IO;
using System.Diagnostics;
using System.Linq;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;

internal sealed partial class ClientPackage {
    const string Prior="4.0.0-rc3";
    const string ShieldName="IPHealthClaudeShield41";
    const string Helper="_internal/IPHealthShield.exe";
    string PreviousDir {get {return Path.Combine(root,Prior);}}
    string PreviousMain {get {return Path.Combine(PreviousDir,Exe);}}
    string PathProof {get {return Path.Combine(data,"ipcheck-path.bin");}}
    string ConsentFile {get {return Path.Combine(data,"shield-owner.bin");}}
    bool Local {
        get {
            return Same(data,Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"IPHealthMonitor"));
        }
    }
    public bool HasPath {get {return File.Exists(PathProof);}}
    public bool CanRollback {get {return Installed && !IsPrior && File.Exists(PreviousMain);}}
    public bool HasProtection {
        get {
            if(!Local) return false;
            if(File.Exists(ConsentFile) ||
                Directory.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),ShieldName))) return true;
            using(var k=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+ShieldName)) return k!=null;
        }
    }
    static byte[] PreviousRecord() {
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("IPHealth.rc3"))
        using(var ms=new MemoryStream()) {
            if(stream==null) throw new IOException("缺少 4.0 发行校验清单。");
            stream.CopyTo(ms);
            return ms.ToArray();
        }
    }
    public bool IsPrior {
        get {
            try {
                CheckRoots();
                return Installed && new FileInfo(manifest).Length<1024*1024 &&
                    File.ReadAllBytes(manifest).SequenceEqual(PreviousRecord());
            } catch { return false; }
        }
    }
    public void CheckPrior() {
        Plain(PreviousDir);
        var old=new JavaScriptSerializer().Deserialize<ListFile>(Encoding.UTF8.GetString(PreviousRecord()));
        if(old.version!=Prior || !old.hash.ContainsKey(Exe)) throw new InvalidDataException();
        foreach(var kv in old.hash) {
            string path=Below(PreviousDir,kv.Key);
            if(!File.Exists(path)||!Same(Digest(path),kv.Value))
                throw new IOException("4.0 文件与原发行清单不同，未切换版本。请用原安装包核对。");
        }
    }
    void RequireExited() {
        foreach(var p in Process.GetProcessesByName("IPHealthMonitor")) using(p) {
            if(!Local) continue;
            try {
                if(p.SessionId!=Process.GetCurrentProcess().SessionId)continue;
                string path=p.MainModule.FileName;
                if(Same(path,ProgramPath)||Same(path,PreviousMain))
                    throw new IOException("请先右键托盘图标选择「退出监测」，再重试。");
            } catch(InvalidOperationException) { if(!p.HasExited) throw; }
        }
    }

    public void RemoveProtection() {
        if(!HasProtection) return;
        RequireExited();
        CheckRoots();
        Plain(data);
        Plain(ConsentFile);
        string helper=Below(folder,Helper);
        if(!File.Exists(helper) || !Same(Digest(helper),list.hash[Helper])) helper=Below(media,Helper);
        Plain(Path.GetDirectoryName(Path.GetDirectoryName(helper)));
        if(!File.Exists(helper) || !Same(Digest(helper),list.hash[Helper]))
            throw new IOException("保护组件未通过校验。请重新解压 4.1 发行包后再试。");
        var cmd=new ProcessStartInfo(helper,"--remove "+WindowsIdentity.GetCurrent().User.Value) {
            UseShellExecute=true,Verb="runas",WorkingDirectory=Environment.SystemDirectory,WindowStyle=ProcessWindowStyle.Hidden};
        try {
            using(var held=new FileStream(helper,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                if(!Same(Digest(helper),list.hash[Helper]))throw new IOException("保护组件刚有变化，未执行。");
                using(var p=Process.Start(cmd)) {
                    if(p==null || !p.WaitForExit(120000) || p.ExitCode!=0)
                        throw new IOException("本版保护尚未确认移除，已保留监测器。请用原安装账号重试。");
                }
            }
        } catch(System.ComponentModel.Win32Exception) {
            throw new IOException("管理员确认已取消或不可用，已保留监测器。");
        }
        using(var k=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+ShieldName))
            if(k!=null) throw new IOException("保护服务仍在，已停止移除。");
        if(File.Exists(ConsentFile)) {
            try {
                if(new FileInfo(ConsentFile).Length>8192) throw new IOException();
                var raw=ProtectedData.Unprotect(File.ReadAllBytes(ConsentFile),null,DataProtectionScope.CurrentUser);
                var o=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(raw));
                if(!o.ContainsKey("app") || (string)o["app"]!=ShieldName) throw new InvalidDataException();
                File.Delete(ConsentFile);
            } catch { throw new IOException("规则已移除。保护记录归属未能核实，已保留文件。"); }
        }
    }

    static void Replace(string path,byte[] expected,byte[] next) {
        Plain(path);
        if(!File.ReadAllBytes(path).SequenceEqual(expected))
            throw new IOException("安装信息刚有变动，未覆盖新内容。");
        string tmp=Path.Combine(Path.GetDirectoryName(path),".iph-"+Guid.NewGuid().ToString("N")+".tmp");
        using(var file=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
            file.Write(next,0,next.Length);
            file.Flush(true);
        }
        try {File.Replace(tmp,path,null);}
        finally {if(File.Exists(tmp))File.Delete(tmp);}
    }

    void MoveLink(string path,string args,string from,string to,Stack<Action> undo) {
        if(!File.Exists(path)) return;
        if(CheckLink(path,args,false,to)) return;
        if(!CheckLink(path,args,false,from))
            throw new IOException("有同名快捷方式不属于原版本，已保留。请先核对开始菜单。");
        var before=File.ReadAllBytes(path);
        string temp=Path.Combine(Path.GetDirectoryName(path),"iph-"+Guid.NewGuid().ToString("N")+".lnk");
        try {
            if(!CheckLink(temp,args,true,to) || !CheckLink(temp,args,false,to))
                throw new IOException("未能验证新快捷方式。");
            var after=File.ReadAllBytes(temp);
            Replace(path,before,after);
            undo.Push(()=>Replace(path,after,before));
        } finally {if(File.Exists(temp))File.Delete(temp);}
    }

    internal static string MoveEntry(string value,string from,string to) {
        var parts=value.Split(';');
        if(parts.Count(x=>x==from)!=1 || parts.Any(x=>Same(x.Trim().Trim('"'),to)))
            throw new IOException("PATH 有缺失或重复。请先在原版设置里取消加入 PATH，再重试。");
        parts[Array.IndexOf(parts,from)]=to;
        return String.Join(";",parts);
    }
    static void SetEntry(string expected,string next,RegistryValueKind kind) {
        using(var k=Registry.CurrentUser.OpenSubKey("Environment",true)) {
            if(k==null || k.GetValueKind("Path")!=kind ||
               !Object.Equals(k.GetValue("Path",null,RegistryValueOptions.DoNotExpandEnvironmentNames),expected))
                throw new IOException("PATH 刚有变动，未覆盖。");
            k.SetValue("Path",next,kind);
        }
        IntPtr output;
        SendMessageTimeout((IntPtr)0xffff,0x001A,IntPtr.Zero,"Environment",2,750,out output);
    }
    void MoveCommand(string from,string to,bool pathConfirmed,Stack<Action> undo) {
        if(!HasPath)return;
        Plain(data); Plain(PathProof);
        if(!Local || !pathConfirmed || new FileInfo(PathProof).Length>16384)
            throw new IOException("更新已有 PATH 条目需单独确认。");
        byte[] proof=File.ReadAllBytes(PathProof);
        var raw=ProtectedData.Unprotect(proof,null,DataProtectionScope.CurrentUser);
        var json=new JavaScriptSerializer();
        var obj=json.Deserialize<Receipt>(Encoding.UTF8.GetString(raw));
        if(obj.directory!=from) throw new IOException("无法核实 PATH 归属，已保留。");
        string value;
        RegistryValueKind kind;
        using(var k=Registry.CurrentUser.OpenSubKey("Environment",false)) {
            if(k==null)throw new IOException("无法读取用户 PATH。");
            kind=k.GetValueKind("Path");
            value=k.GetValue("Path",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        }
        if(value==null || (kind!=RegistryValueKind.String && kind!=RegistryValueKind.ExpandString) || obj.kind!=(int)kind)
            throw new IOException("PATH 类型有变化，已保留。");
        string next=MoveEntry(value,from,to);
        obj.directory=to;
        var moved=ProtectedData.Protect(Encoding.UTF8.GetBytes(json.Serialize(obj)),null,DataProtectionScope.CurrentUser);
        Replace(PathProof,proof,moved);
        undo.Push(()=>Replace(PathProof,moved,proof));
        SetEntry(value,next,kind);
        undo.Push(()=>SetEntry(next,value,kind));
    }
    public void SwitchVersion(bool back,bool pathConfirmed) {
        RequireExited();
        CheckRoots();
        if(back) CheckInstalled();
        else if(!IsPrior) throw new IOException("需使用原版的卸载或升级工具。仅支持 4.0 RC3 直接升级。");
        CheckPrior();
        if(!back) {
            CheckPackage();
            if(!Directory.Exists(folder)) {
                string draft=Path.Combine(root,"stage-"+Guid.NewGuid().ToString("N").Substring(0,12));
                string staged=Path.Combine(draft,Revision);
                Directory.CreateDirectory(staged);
                try {
                    foreach(var item in list.hash) {
                        string dest=Below(staged,item.Key);
                        Directory.CreateDirectory(Path.GetDirectoryName(dest));
                        File.Copy(Below(media,item.Key),dest,false);
                    }
                    CheckFiles(staged);
                    Directory.Move(staged,folder);
                    IfEmpty(draft);
                } finally { if(Directory.Exists(staged))RemoveKnown(staged,draft); }
            }
            CheckFiles(folder);
        }
        RequireExited();
        string from=back?ProgramPath:PreviousMain;
        string to=back?PreviousMain:ProgramPath;
        string fromBin=Path.Combine(Path.GetDirectoryName(from),"bin");
        string toBin=Path.Combine(Path.GetDirectoryName(to),"bin");
        var undo=new Stack<Action>();
        try {
            MoveLink(menu,"",from,to,undo);
            MoveLink(startup,"--tray",from,to,undo);
            MoveLink(command,"--terminal",Path.Combine(fromBin,"ipcheck.exe"),Path.Combine(toBin,"ipcheck.exe"),undo);
            MoveCommand(fromBin,toBin,pathConfirmed,undo);
            if(back && HasProtection) RemoveProtection();
            var before=back?embedded:PreviousRecord();
            var after=back?PreviousRecord():embedded;
            Replace(manifest,before,after);
            undo.Push(()=>Replace(manifest,after,before));
            if(back)CheckPrior();else CheckInstalled();
        } catch {
            bool failed=false;
            while(undo.Count>0) try {undo.Pop()();} catch {failed=true;}
            if(failed) throw new IOException("切换未完成。已保留两个程序目录，请重新打开安装管理核对。");
            throw;
        }
        if(back)RemoveKnown(folder,root);
    }
}
