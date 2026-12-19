// Per-user setup. Only the separately verified protection remover uses UAC.
using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: AssemblyTitle("IP 健康监测 · 安装管理")]
[assembly: AssemblyProduct("IP 健康监测")]
[assembly: AssemblyVersion("4.1.0.0")]
[assembly: AssemblyFileVersion("4.1.0.0")]

internal sealed partial class ClientPackage {
    public sealed class ListFile {
        public string version { get; set; }
        public Dictionary<string,string> hash { get; set; }
    }

    public const string Revision="4.1.0";
    const string Exe="IPHealthMonitor.exe";
    const string Owned="IPHealthMonitor.31.CurrentUser";
    const string LinkName="IP 健康监测.lnk";
    readonly byte[] embedded;
    readonly ListFile list;
    readonly string menu,startup,quick,media,root,folder,manifest,command,data;
    public string ProgramPath { get { return Path.Combine(folder,Exe); } }
    public int Count { get { return list.hash.Count; } }
    public bool Installed { get { return File.Exists(manifest); } }
    public bool HasMedia { get { return File.Exists(Path.Combine(media,Exe)); } }

    public ClientPackage(string package,string local,string programs,string start) {
        media=Path.GetFullPath(Path.Combine(package,"IPHealthMonitor"));
        root=Path.GetFullPath(Path.Combine(local,"Programs","IPHealthMonitor"));
        folder=Path.Combine(root,Revision);
        manifest=Path.Combine(root,"installation.json");
        data=Path.GetFullPath(Path.Combine(local,"IPHealthMonitor"));
        command=Path.Combine(programs,"打开检查终端.lnk");
        menu=Path.Combine(programs,LinkName);
        startup=Path.Combine(start,LinkName);
        quick=Path.Combine(package,"打开 IP 健康监测.lnk");
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("IPHealth.filelist"))
        using(var ms=new MemoryStream()) {
            if(stream==null) throw new InvalidDataException("缺少安装清单。");
            stream.CopyTo(ms);
            embedded=ms.ToArray();
        }
        list=new JavaScriptSerializer().Deserialize<ListFile>(Encoding.UTF8.GetString(embedded));
        if(list==null || list.version!=Revision || list.hash==null || !list.hash.ContainsKey(Exe))
            throw new InvalidDataException("安装清单版本不一致。");
    }

    public static ClientPackage Here() {
        return new ClientPackage(AppDomain.CurrentDomain.BaseDirectory,
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.Programs),
            Environment.GetFolderPath(Environment.SpecialFolder.Startup));
    }

    static bool Same(string a,string b) { return String.Equals(a,b,StringComparison.OrdinalIgnoreCase); }

    static void Plain(string filename) {
        if((File.Exists(filename)||Directory.Exists(filename)) &&
           (File.GetAttributes(filename)&FileAttributes.ReparsePoint)!=0)
            throw new IOException("发现重定向路径，已停止操作。");
    }

    static string Below(string dir,string relative) {
        if (Path.IsPathRooted(relative) || relative.Contains(":")) throw new IOException("无效的文件路径。");
        string prefix=Path.GetFullPath(dir).TrimEnd('\\')+"\\";
        string file=Path.GetFullPath(Path.Combine(prefix,relative.Replace('/','\\')));
        if(!file.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)) throw new IOException("文件路径超出应用目录。");
        string cursor=file;
        while(cursor!=null && cursor.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)) {
            Plain(cursor);
            cursor=Path.GetDirectoryName(cursor);
        }
        return file;
    }

    static string Digest(string file) {
        using(var input=File.OpenRead(file))
        using(var sha=SHA256.Create()) {
            return BitConverter.ToString(sha.ComputeHash(input)).Replace("-","");
        }
    }

    void CheckRoots() {
        Plain(Path.GetDirectoryName(root)); Plain(root); Plain(folder); Plain(manifest);
    }

    void CheckFiles(string dir) {
        Plain(dir);
        foreach(var entry in list.hash) {
            var file=Below(dir,entry.Key);
            if(!File.Exists(file) || !Same(Digest(file),entry.Value))
                throw new IOException("文件缺失或校验不一致，已停止操作。\n"+entry.Key);
        }
    }

    public void CheckInstalled() {
        CheckRoots();
        if(!Installed || !File.ReadAllBytes(manifest).SequenceEqual(embedded))
            throw new IOException("没有匹配本版本的安装记录。请使用对应版本的管理工具。");
        CheckFiles(folder);
    }

    public void CheckPackage() {
        if(!HasMedia) throw new IOException("未找到安装文件。请完整解压 Windows 版后，在解压目录中打开安装管理。");
        CheckFiles(media);
    }

    bool CheckLink(string file,string args,bool write,string expected=null) {
        Plain(Path.GetDirectoryName(file)); Plain(file);
        if(!write && !File.Exists(file)) return false;
        if(write && File.Exists(file)) throw new IOException("发现已有快捷方式，未覆盖。");
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic link=null;
        try {
            link=shell.CreateShortcut(file);
            if(write) {
                link.TargetPath=expected??ProgramPath;
                link.Description=Owned;
                link.WorkingDirectory=Path.GetDirectoryName(expected??ProgramPath);
                link.Arguments=args;
                link.IconLocation=(expected??ProgramPath)+",0";
                link.Save();
            }
            return Same((string)link.TargetPath,expected??ProgramPath) && (string)link.Arguments==args &&
                (string)link.Description==Owned;
        } finally {
            if(link!=null) Marshal.FinalReleaseComObject(link);
            Marshal.FinalReleaseComObject(shell);
        }
    }

    public void Install() {
        CheckRoots();
        bool backupOnly=Directory.Exists(root)&&!Directory.EnumerateFileSystemEntries(root).Any(x=>(!Same(x,Path.Combine(root,"3.2.0")) && !Same(x,Path.Combine(root,"4.0.0-rc1")) && !Same(x,Path.Combine(root,"4.0.0-rc2")) && !Same(x,PreviousDir))||!Directory.Exists(x));
        if(Directory.Exists(root)&&!backupOnly||File.Exists(root)||File.Exists(menu))
            throw new IOException("已有安装目录或快捷方式。未覆盖任何已有版本。");
        CheckPackage();
        var parent=Path.GetDirectoryName(root);
        Directory.CreateDirectory(parent);
        string draft=Path.Combine(parent,"ipg-"+Guid.NewGuid().ToString("N").Substring(0,16));
        if(Directory.Exists(draft)||File.Exists(draft)) throw new IOException("临时目录占用，请重试。");
        var staged=Path.Combine(draft,Revision);
        Directory.CreateDirectory(staged);
        bool ready=false;
        try {
            foreach(var item in list.hash) {
                string dest=Below(staged,item.Key);
                Directory.CreateDirectory(Path.GetDirectoryName(dest));
                File.Copy(Below(media,item.Key),dest,false);
            }
            CheckFiles(staged);
            File.WriteAllBytes(Path.Combine(draft,"installation.json"),embedded);
            if(backupOnly) {
                Directory.Move(staged,folder);
                try{File.Move(Path.Combine(draft,"installation.json"),manifest);}
                catch {Directory.Move(folder,staged);throw;}
                IfEmpty(draft);
            } else Directory.Move(draft,root);
            ready=true;
        } finally {
            if(!ready && Directory.Exists(draft)) {
                try { RemoveKnown(staged,draft); }
                catch { /* preserve unknown or locked items */ }
            }
        }
        if(!CheckLink(menu,"",true)||!CheckLink(menu,"",false))
            throw new IOException("程序已安装，但开始菜单快捷方式未能创建。");
        CheckInstalled();
    }

    static void IfEmpty(string dir) {
        Plain(dir);
        if(Directory.Exists(dir)&&!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir,false);
    }

    void RemoveKnown(string files,string where) {
        if(!Same(Path.Combine(where,Revision),files)) throw new IOException("拒绝处理不匹配的目录。");
        Plain(where); Plain(files);
        var dirs=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var item in list.hash) {
            string file=Below(files,item.Key);
            if(File.Exists(file)) {
                if(!Same(Digest(file),item.Value)) throw new IOException("有文件已改变，已保留。");
                File.Delete(file);
            }
            var dir=Path.GetDirectoryName(file);
            while(dir!=null && dir.StartsWith(files+"\\",StringComparison.OrdinalIgnoreCase)) {
                dirs.Add(dir);
                dir=Path.GetDirectoryName(dir);
            }
        }
        foreach(var dir in dirs.OrderByDescending(x=>x.Length)) IfEmpty(dir);
        IfEmpty(files);
        string meta=Path.Combine(where,"installation.json");
        Plain(meta);
        if(File.Exists(meta)&&File.ReadAllBytes(meta).SequenceEqual(embedded)) File.Delete(meta);
        IfEmpty(where);
    }

    [DllImport("user32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr SendMessageTimeout(IntPtr wnd,uint id,IntPtr wp,string lp,uint flags,uint ms,out IntPtr result);
    public sealed class Receipt {
        public string directory {get;set;}
        public int kind {get;set;}
        public bool created {get;set;}
    }
    internal static string Subtract(string prior,string dir,bool created) {
        if(prior==null)return null;
        var pieces=prior.Split(';').ToList();
        if(!pieces.Contains(dir))return prior;
        if(pieces.Count(x=>x==dir)!=1)throw new IOException("PATH 中有重复项，无法确认归属。已保留原值，请检查。");
        pieces.Remove(dir);
        string value=String.Join(";",pieces);
        return value==""&&created?null:value;
    }
    void UndoPath() {
        string receipt=Path.Combine(data,"ipcheck-path.bin");
        Plain(data);Plain(receipt);
        if(!File.Exists(receipt))return;
        if(new FileInfo(receipt).Length>16384)throw new IOException("无法核对 PATH 记录，已保留。");
        var raw=ProtectedData.Unprotect(File.ReadAllBytes(receipt),null,DataProtectionScope.CurrentUser);
        var obj=new JavaScriptSerializer().Deserialize<Receipt>(Encoding.UTF8.GetString(raw));
        if(obj.directory!=Path.Combine(folder,"bin") || !Same(data,Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"IPHealthMonitor")))
            throw new IOException("PATH 记录不属于当前安装，已停止移除。");
        using(var k=Registry.CurrentUser.OpenSubKey("Environment",true)){
            if(k==null)throw new IOException("无法核实用户环境变量，已保留。");
            object old=k.GetValue("Path",null,RegistryValueOptions.DoNotExpandEnvironmentNames);
            if(old!=null){
                var kind=k.GetValueKind("Path");
                if(!(old is string)||(kind!=RegistryValueKind.String&&kind!=RegistryValueKind.ExpandString))
                    throw new IOException("PATH 类型异常，已停止移除。");
                var next=Subtract((string)old,obj.directory,obj.created);
                if(next!=(string)old){
                    if(!old.Equals(k.GetValue("Path",null,RegistryValueOptions.DoNotExpandEnvironmentNames))||kind!=k.GetValueKind("Path"))
                        throw new IOException("PATH 刚发生变化，请重试。");
                    if(next==null)k.DeleteValue("Path");else k.SetValue("Path",next,kind);
                    if(!Object.Equals(next,k.GetValue("Path",null,RegistryValueOptions.DoNotExpandEnvironmentNames)))
                        throw new IOException("PATH 已变化，请核对。");
                    IntPtr output;
                    SendMessageTimeout((IntPtr)0xffff,0x001A,IntPtr.Zero,"Environment",2,750,out output);
                }
            }
        }
        File.Delete(receipt);
    }

    List<string> PersonalFiles(){
        Plain(data);
        string receipt=Below(data,"uninstall-receipt.bin");
        if(!File.Exists(receipt)||new FileInfo(receipt).Length>65536)
            throw new IOException("没有完整的退出记录。请先打开客户端，正常退出后重试，或选择保留个人记录。");
        var raw=ProtectedData.Unprotect(File.ReadAllBytes(receipt),null,DataProtectionScope.CurrentUser);
        var obj=new JavaScriptSerializer().Deserialize<ListFile>(Encoding.UTF8.GetString(raw));
        var all=new[]{"settings.json","observations.db","identity.bin","lite.bin","lamp.json","status.json"};
        if(obj.version!=Revision||!obj.hash.ContainsKey("identity.bin")||!obj.hash.ContainsKey("observations.db")||
              obj.hash.Keys.Any(k=>!all.Contains(k))||new[]{"-wal","-shm","-journal"}.Any(s=>File.Exists(Below(data,"observations.db"+s))))
            throw new IOException("个人数据归属或写入状态不明，未清理。");
        var files=new List<string>();
        foreach(var name in all){
            var path=Below(data,name);
            if(!File.Exists(path)&&!obj.hash.ContainsKey(name))continue;
            if(!obj.hash.ContainsKey(name)||!File.Exists(path)||!Same(obj.hash[name],Digest(path)))
                throw new IOException("本机记录有变化，未清理。请先核对。");
            files.Add(path);
        }
        files.Add(receipt);
        return files;
    }

    public void Remove(bool keep=true) {
        CheckInstalled();
        RequireExited();
        var ours=new List<string>();
        if(CheckLink(menu,"",false)) ours.Add(menu);
        if(CheckLink(startup,"--tray",false)) ours.Add(startup);
        if(CheckLink(quick,"",false)) ours.Add(quick);
        if(CheckLink(command,"--terminal",false,Path.Combine(folder,"bin","ipcheck.exe")))ours.Add(command);
        var saved=keep?new List<string>():PersonalFiles();
        RemoveProtection();
        UndoPath();
        foreach(var link in ours) File.Delete(link);
        foreach(var file in saved) File.Delete(file);
        RemoveKnown(folder,root);
    }
}


internal sealed class SetupWindow : Form {
    readonly ClientPackage package;
    readonly Label status=new Label();
    readonly Label detail=new Label();
    readonly Button primary=new Button(), verify=new Button(), remove=new Button();
    readonly Button protection=new Button(), rollback=new Button();
    readonly Color green=Color.FromArgb(5,103,85);
    readonly Color ink=Color.FromArgb(24,49,65);
    readonly Color muted=Color.FromArgb(77,100,117);
    bool working=false;

    Label Caption(Control parent,string value,Rectangle rect,float size,FontStyle weight,Color color) {
        var label=new Label();
        label.Text=value; label.Bounds=rect; label.ForeColor=color;
        label.Font=new Font("Microsoft YaHei UI",size,weight,GraphicsUnit.Point);
        parent.Controls.Add(label);
        return label;
    }

    void ActionButton(Button b,string label,Rectangle bounds,bool main,EventHandler action) {
        b.Text=label; b.Bounds=bounds; b.FlatStyle=FlatStyle.Flat;
        b.FlatAppearance.BorderColor=main?green:Color.FromArgb(195,210,219);
        b.BackColor=main?green:Color.White; b.ForeColor=main?Color.White:ink;
        b.Cursor=Cursors.Hand;
        b.Click+=action;
        Controls.Add(b);
    }

    public SetupWindow(ClientPackage pkg) {
        package=pkg;
        Text="IP 健康监测 · 安装管理";
        AutoScaleDimensions=new SizeF(96,96); AutoScaleMode=AutoScaleMode.Dpi;
        ClientSize=new Size(534,398);
        BackColor=Color.FromArgb(243,246,249);
        Font=new Font("Microsoft YaHei UI",10,FontStyle.Regular);
        StartPosition=FormStartPosition.CenterScreen;
        FormBorderStyle=FormBorderStyle.FixedDialog;
        MaximizeBox=false;
        Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Caption(this,"IP 健康监测",new Rectangle(23,21,300,43),18,FontStyle.Bold,ink);
        Caption(this,"Windows  ·  v"+ClientPackage.Revision,new Rectangle(325,31,200,25),10,FontStyle.Regular,muted);
        var panel=new Panel();
        panel.Bounds=new Rectangle(24,73,486,138);
        panel.BackColor=Color.White;
        Controls.Add(panel);
        status.Bounds=new Rectangle(17,15,453,32);
        status.Font=new Font("Microsoft YaHei UI",12,FontStyle.Bold);
        status.ForeColor=green;
        panel.Controls.Add(status);
        detail.Bounds=new Rectangle(17,53,453,75);
        detail.ForeColor=muted;
        panel.Controls.Add(detail);
        Caption(this,"默认普通监测。Claude 保护可在向导中单独选择。本版未签名。",new Rectangle(23,220,495,36),9,FontStyle.Regular,muted);
        ActionButton(primary,"打开程序",new Rectangle(351,265,159,41),true,delegate {Perform(package.IsPrior?"upgrade":package.Installed?"open":"install");});
        ActionButton(rollback,"回到 4.0 RC3",new Rectangle(24,327,150,40),false,delegate {Perform("rollback");});
        ActionButton(protection,"单独移除 Claude 保护",new Rectangle(285,327,225,40),false,delegate {Perform("shield");});
        ActionButton(verify,"核对文件",new Rectangle(222,265,117,41),false,delegate {Perform("verify");});
        ActionButton(remove,"移除此版本",new Rectangle(24,265,150,41),false,delegate {
            var answer=MessageBox.Show(this,"移除本版本时，保留绑定、设置与历史吗？\n\n选「是」保留记录并移除程序。选「否」会再确认一次是否清理当前记录。选「取消」返回。\n本程序加入的 PATH 和快捷方式也会移除。升级备份始终保留。",
                "移除并保留个人记录？",MessageBoxButtons.YesNoCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button3);
            if(answer==DialogResult.Yes) Perform("remove");
            if(answer==DialogResult.No&&MessageBox.Show(this,"将移除程序并永久删除当前绑定、设置、查询凭据和历史。升级备份不变。\n\n确定继续？",
                "永久清理当前记录",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.Yes)Perform("purge");
        });
        FormClosing+=delegate(object sender,FormClosingEventArgs e) {
            if(working&&e.CloseReason==CloseReason.UserClosing) e.Cancel=true;
        };
        UpdateControls();
        status.Text=package.IsPrior?"可从 4.0 RC3 升级":package.Installed?"当前用户已安装":"当前用户尚未安装此版本";
        detail.Text=package.IsPrior?"请先退出旧监测器。升级将保留已有绑定、设置、历史和旧版程序。打开新版后可在设置里选择 Claude 保护。":package.Installed?"可打开已有程序，或核对安装目录中的文件完整性。需要移除时，请先从托盘退出监测。":
            package.HasMedia?"安装到当前用户的程序目录并添加开始菜单入口。首次使用时会要求你核对并确认固定出口。":
            "本工具可核对和移除已安装的同版本客户端。如需安装，请先完整解压 Windows 版。";
    }

    double HeightScale() {using(var g=CreateGraphics())return g.DpiY/96.0;}
    void UpdateControls() {
        bool installed=package.Installed;
        primary.Text=package.IsPrior?"升级并打开":installed?"打开程序":"安装并打开";
        primary.Enabled=verify.Enabled=!working&&(installed||package.HasMedia);
        remove.Enabled=!working&&installed&&!package.IsPrior;
        rollback.Enabled=!working&&package.CanRollback;
        protection.Enabled=!working&&package.HasProtection;
        ClientSize=new Size(ClientSize.Width,(int)(HeightScale()*(package.CanRollback||package.HasProtection?398:332)));
        protection.Visible=package.HasProtection;
        rollback.Visible=package.CanRollback;
        Cursor=working?Cursors.WaitCursor:Cursors.Default;
    }

    void Perform(string action) {
        if(working) return;
        bool pathConfirmed=false;
        if(action=="upgrade"||action=="rollback"){
            if(MessageBox.Show(this,action=="upgrade"?"请先从托盘退出旧版。将核对两个版本，保留个人记录及原程序，更新本程序创建的快捷方式。继续升级？":
                "请先退出 Claude 和监测器。将保留个人记录，恢复已核验的 4.0 RC3 和原快捷方式，移除 4.1 程序。继续回退？",
                "确认切换版本",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            if(package.HasPath){
                if(MessageBox.Show(this,"已确认的 ipcheck 入口随版本变化。只替换当前用户 PATH 里本程序曾添加的那一项，是否同意？",
                    "更新已有 PATH 条目",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
                pathConfirmed=true;
            }
        }
        if((action=="remove"||action=="purge"||action=="rollback"||action=="shield")&&package.HasProtection){
            if(MessageBox.Show(this,"请先退出 Claude 和监测器。继续后会请求管理员权限，移除 4.1 专用服务及其过滤规则。之后 Claude 可按系统设置自行联网。已有独立守护不变。是否继续？",
                "移除本版 Claude 保护？",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
        }
        working=true; UpdateControls();
        status.Text="正在核对文件…"; detail.Text="请稍候。所有校验都在本机完成。";
        Thread thread=new Thread((ThreadStart)delegate {
            string problem=null;
            try {
                if(action=="install") package.Install();
                else if(action=="upgrade"||action=="rollback") package.SwitchVersion(action=="rollback",pathConfirmed);
                else if(action=="shield") package.RemoveProtection();
                else if(action=="verify"&&package.IsPrior){package.CheckPackage();package.CheckPrior();}
                else if(action=="remove"||action=="purge") package.Remove(action!="purge");
                else if(package.Installed) package.CheckInstalled();
                else package.CheckPackage();
                if(action=="install" || action=="open" || action=="upgrade") {
                    var si=new ProcessStartInfo(package.ProgramPath);
                    si.WorkingDirectory=Path.GetDirectoryName(package.ProgramPath);
                    si.UseShellExecute=false;
                    Process.Start(si);
                }
            } catch(PathTooLongException) {
                problem="解压目录过深。请将整个 Windows 包解压到较短的路径，再重新打开。";
            } catch(Exception err) {
                problem=err is IOException?err.Message:"未能完成操作。请检查当前用户权限、文件占用和解压路径。";
            }
            if(IsDisposed) return;
            BeginInvoke((Action)delegate {
                working=false; UpdateControls();
                if(problem!=null) {
                    status.Text="操作未完成"; detail.Text=problem;
                } else if(action=="rollback") {
                    status.Text="已回到 4.0 RC3"; detail.Text="个人记录已保留。请从开始菜单打开，后续使用 4.0 RC3 安装管理。";
                } else if(action=="shield") {
                    status.Text="已移除 4.1 专用保护"; detail.Text="监测器和个人记录已保留，Claude 将按系统设置联网。";
                } else if(action=="purge") {
                    status.Text="已移除本版本"; detail.Text="已清理归属确认的当前记录。升级备份及其他文件保留。";
                } else if(action=="remove") {
                    status.Text="已移除本版本"; detail.Text="本机数据已保留。重新安装后可继续使用。";
                } else if(action=="verify") {
                    status.Text="文件核对通过"; detail.Text="已核对 "+package.Count+" 个程序文件的 SHA-256，内容与本版本清单一致。";
                } else {
                    status.Text="程序已打开"; detail.Text="以后可从开始菜单或系统托盘打开。如未绑定，请在程序内确认固定出口。";
                }
            });
        });
        thread.IsBackground=true;
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
    }
}

internal static class Manager {
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [STAThread] static int Main(string[] args) {
        try {
            SetProcessDPIAware();
            var pkg=ClientPackage.Here();
            if(args.Length==1 && args[0]=="--verify-media") { pkg.CheckPackage(); return 0; }
            if(args.Length==1 && args[0]=="--verify") {
                if(pkg.IsPrior) { pkg.CheckPackage(); pkg.CheckPrior(); }
                else if(pkg.Installed) pkg.CheckInstalled();
                else pkg.CheckPackage();
                return 0;
            }
            if(args.Length!=0) return 2;
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupWindow(pkg));
            return 0;
        } catch {
            if(args.Length==0) MessageBox.Show("无法读取安装信息。请核对解压路径和文件完整性。","IP 健康监测");
            return 1;
        }
    }
}
