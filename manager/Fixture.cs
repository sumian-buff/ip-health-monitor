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
        catch(Exception e) { Console.WriteLine(e.GetType().Name); return 1; }
    }
    static int Test(string[] args) {
        if(args.Length!=2) return 2;
        var dir=@"C:\Example Folder\bin";
        Must(ClientPackage.Subtract("%USERPROFILE%;X;;"+dir+";Y",dir,false)=="%USERPROFILE%;X;;Y","Literal Path removal preserves order and references");
        Must(ClientPackage.Subtract(dir,dir,true)==null && ClientPackage.Subtract(dir,dir,false)=="","Only delete a newly created Path");
        Must(ClientPackage.Subtract(dir+"2",dir,true)==dir+"2","Leave similar directory untouched");
        bool declined=false;try{ClientPackage.Subtract(dir+";"+dir,dir,false);}catch(IOException){declined=true;}
        Must(declined,"Ambiguous Path not changed");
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
        Console.WriteLine(root);
        return 0;
    }
}
