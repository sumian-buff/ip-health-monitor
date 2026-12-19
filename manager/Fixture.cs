using System;
using System.IO;
using System.Drawing;
using System.Windows.Forms;
using System.Linq;
using System.Diagnostics;

internal static class Fixture {
    static void Must(bool cond,string note) {
        if(!cond) throw new Exception(note);
        Console.WriteLine("OK  "+note);
    }
    [STAThread] static int Main(string[] args) {
        try { return Test(args); }
        catch(Exception e) { Console.WriteLine(e.ToString()); return 1; }
    }
    static void Link(dynamic ws,string path,string target,string args,string owner) {
        dynamic link=ws.CreateShortcut(path);
        link.TargetPath=target;
        link.WorkingDirectory=Path.GetDirectoryName(target);
        link.Description=owner;
        link.Arguments=args;
        link.Save();
        System.Runtime.InteropServices.Marshal.FinalReleaseComObject(link);
    }
    static void Migration(string root,string media,string rc3) {
        var local=Path.Combine(root,"Local");
        var menu=Path.Combine(root,"Start");
        var startup=Path.Combine(menu,"Startup");
        var install=Path.Combine(local,"Programs","IPHealthMonitor");
        var prev=Path.Combine(install,"4.0.0-rc3");
        var data=Path.Combine(local,"IPHealthMonitor");
        var record=Path.Combine(install,"installation.json");
        var latest=new ClientPackage(media,local,menu,startup);
        Directory.CreateDirectory(startup);
        Directory.CreateDirectory(prev);
        Directory.CreateDirectory(data);
        var history=Path.Combine(data,"history.tmp");
        File.WriteAllText(history,"unchanged");
        File.Copy(Path.Combine(rc3,"installation.json"),record);
        Must(latest.IsPrior, "Original signed-off RC3 manifest recognized");
        var list=new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<ClientPackage.ListFile>(File.ReadAllText(record));
        foreach(var pair in list.hash) {
            var target=Path.Combine(prev,pair.Key);
            Directory.CreateDirectory(Path.GetDirectoryName(target));
            File.Copy(Path.Combine(rc3,"IPHealthMonitor",pair.Key),target);
        }
        latest.CheckPrior();
        string oldExe=Path.Combine(prev,"IPHealthMonitor.exe");
        string oldCli=Path.Combine(prev,"bin","ipcheck.exe");
        string menuLink=Path.Combine(menu,"IP 健康监测.lnk");
        string loginLink=Path.Combine(startup,"IP 健康监测.lnk");
        string cliLink=Path.Combine(menu,"打开检查终端.lnk");
        const string mine="IPHealthMonitor.31.CurrentUser";
        dynamic ws=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        Link(ws,menuLink,oldExe,"",mine);
        Link(ws,loginLink,oldExe,"--tray",mine);
        Link(ws,cliLink,oldCli,"--terminal","foreign");
        string dummy=Path.Combine(prev,"_internal","config.json");
        byte[] config=File.ReadAllBytes(dummy);
        File.AppendAllText(dummy,"!");
        bool refused=false;
        try { latest.SwitchVersion(false,false); } catch(IOException) { refused=true; }
        Must(refused && latest.IsPrior && !File.Exists(latest.ProgramPath),"Modified RC3 refused before staging");
        File.WriteAllBytes(dummy,config);
        var before=File.ReadAllBytes(menuLink);
        var beforeLogin=File.ReadAllBytes(loginLink);
        var beforeCli=File.ReadAllBytes(cliLink);
        refused=false;
        try { latest.SwitchVersion(false,false); } catch(IOException) { refused=true; }
        Must(refused && latest.IsPrior && File.ReadAllBytes(menuLink).SequenceEqual(before) &&
            File.ReadAllBytes(loginLink).SequenceEqual(beforeLogin) && File.ReadAllBytes(cliLink).SequenceEqual(beforeCli),
            "Foreign CLI shortcut preserved and switch fully unwound");
        Link(ws,cliLink,oldCli,"--terminal",mine);
        latest.SwitchVersion(false,false);
        latest.CheckInstalled();
        latest.CheckPrior();
        Must(latest.CanRollback && !latest.IsPrior && File.Exists(oldExe),"Original files kept after upgrade");
        Must((string)ws.CreateShortcut(menuLink).TargetPath==latest.ProgramPath &&
            (string)ws.CreateShortcut(loginLink).TargetPath==latest.ProgramPath &&
            (string)ws.CreateShortcut(loginLink).Arguments=="--tray" &&
            (string)ws.CreateShortcut(cliLink).TargetPath==Path.Combine(Path.GetDirectoryName(latest.ProgramPath),"bin","ipcheck.exe"),
            "Menu, login and terminal now target 4.1");
        latest.SwitchVersion(true,false);
        latest.CheckPrior();
        Must(latest.IsPrior && !File.Exists(latest.ProgramPath) && File.ReadAllText(history)=="unchanged" &&
             File.ReadAllBytes(record).SequenceEqual(File.ReadAllBytes(Path.Combine(rc3,"installation.json"))),
             "Exact prior installation restored, history preserved");
        Must((string)ws.CreateShortcut(menuLink).TargetPath==oldExe &&
            (string)ws.CreateShortcut(loginLink).TargetPath==oldExe &&
            (string)ws.CreateShortcut(cliLink).TargetPath==oldCli &&
            (string)ws.CreateShortcut(cliLink).Arguments=="--terminal","All original links restored");
        System.Runtime.InteropServices.Marshal.FinalReleaseComObject(ws);
    }
    static int Test(string[] args) {
        if(args.Length<2 || args.Length>3) return 2;
        var dir=@"C:\Example Folder\bin";
        Must(ClientPackage.Subtract("%USERPROFILE%;X;;"+dir+";Y",dir,false)=="%USERPROFILE%;X;;Y","Literal Path removal preserves order and references");
        Must(ClientPackage.Subtract(dir,dir,true)==null && ClientPackage.Subtract(dir,dir,false)=="","Only delete a newly created Path");
        Must(ClientPackage.Subtract(dir+"2",dir,true)==dir+"2","Leave similar directory untouched");
        bool declined=false;try{ClientPackage.Subtract(dir+";"+dir,dir,false);}catch(IOException){declined=true;}
        Must(declined,"Ambiguous Path not changed");
        Must(ClientPackage.MoveEntry("%PATHVAR%;;"+dir+";X",dir,"New")=="%PATHVAR%;;New;X","Upgrade replaces only one owned PATH token");
        foreach(var current in new[]{"Y",dir+";"+dir,dir+";\"New\""}) {
            declined=false;
            try {ClientPackage.MoveEntry(current,dir,"New");} catch(IOException){declined=true;}
            Must(declined,"Reject ambiguous or absent PATH when switching");
        }
        string root=Path.Combine(Path.GetTempPath(),"mgr-"+Guid.NewGuid().ToString("N").Substring(0,12));
        if(Directory.Exists(root)) throw new IOException("Fixture already exists");
        string local=Path.Combine(root,"Local");
        string menu=Path.Combine(root,"StartMenu");
        string startup=Path.Combine(menu,"Startup");
        string data=Path.Combine(local,"IPHealthMonitor");
        Directory.CreateDirectory(startup); Directory.CreateDirectory(data);
        string keep=Path.Combine(data,"history.tmp");
        File.WriteAllText(keep,"fake");
        var pkg=new ClientPackage(Path.GetFullPath(args[0]),local,menu,startup);
        Must(!pkg.Installed && pkg.HasMedia,"Pristine isolated profile");
        pkg.CheckPackage();
        pkg.Install();
        Must(File.Exists(pkg.ProgramPath),"Installed");
        pkg.CheckInstalled();
        Must(File.Exists(Path.Combine(menu,"IP 健康监测.lnk")),"Menu shortcut");
        bool refused=false;
        try {pkg.Install();}catch(IOException){refused=true;}
        Must(refused,"Existing installation untouched");
        Application.EnableVisualStyles();
        using(var f=new SetupWindow(pkg))
        using(var shot=new Bitmap(f.Width,f.Height)) {
            f.ShowInTaskbar=false;
            f.StartPosition=FormStartPosition.Manual;
            f.Location=new Point(-23000,-23000);
            f.Show();
            Application.DoEvents();
            f.DrawToBitmap(shot,new Rectangle(0,0,f.Width,f.Height));
            shot.Save(args[1],System.Drawing.Imaging.ImageFormat.Png);
            f.Close();
        }
        var duplicate=Path.Combine(startup,"IP 健康监测.lnk");
        var stranger=Path.Combine(startup,"other.lnk");
        dynamic ws=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic other=ws.CreateShortcut(duplicate);
        other.TargetPath=System.Reflection.Assembly.GetExecutingAssembly().Location;
        other.Description="Not owned";
        other.Arguments="--tray";
        other.Save();
        File.Copy(duplicate,stranger);
        string modified=Path.Combine(Path.GetDirectoryName(pkg.ProgramPath),"_internal","config.json");
        byte[] content=File.ReadAllBytes(modified);
        File.AppendAllText(modified,"x");
        refused=false;
        try {pkg.Remove();}catch(IOException){refused=true;}
        Must(refused && File.Exists(pkg.ProgramPath),"Refuse modified binaries before any removal");
        File.WriteAllBytes(modified,content);
        var bonus=Path.Combine(Path.GetDirectoryName(pkg.ProgramPath),"user-note.txt");
        File.WriteAllText(bonus,"preserve");
        pkg.Remove();
        Must(!File.Exists(pkg.ProgramPath) && !pkg.Installed,"Removed owned application");
        Must(!File.Exists(Path.Combine(menu,"IP 健康监测.lnk")),"Removed owned shortcut");
        Must(File.Exists(duplicate)&&File.ReadAllBytes(duplicate).SequenceEqual(File.ReadAllBytes(stranger)),"Preserved foreign same-name shortcut");
        Must(File.Exists(keep)&&File.Exists(bonus),"Preserved unrelated items and history");
        if(args.Length==3)Migration(Path.Combine(root,"升级测试 A"),Path.GetFullPath(args[0]),Path.GetFullPath(args[2]));
        Console.WriteLine(root);
        return 0;
    }
}
