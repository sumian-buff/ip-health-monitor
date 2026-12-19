"""Exercise Ctrl+C inside a hidden private console containing only a synthetic client."""
import os
from pathlib import Path
import secrets
import subprocess
import time
import pytest

import localdata as ld


def test_V21_ctrl_c_in_private_console(tmp_path):
    cc=Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    stub=tmp_path/"WaitOnly.cs"
    # The dedicated console never shares an input stream with a user or a real tool.
    stub.write_text(r"""
using System;
using System.IO;
using System.Threading;
using System.Runtime.InteropServices;
using System.Diagnostics;
internal static class WaitOnly {
  [DllImport("kernel32.dll")]static extern uint GetConsoleProcessList(uint[] list,uint size);
  [DllImport("kernel32.dll")]static extern bool GenerateConsoleCtrlEvent(uint ev,uint group);
  public static int Main(){
    using(var file=new StreamWriter("messages.txt")){
      file.AutoFlush=true;Console.SetOut(file);
      var signal=new Thread(delegate(){
        Thread.Sleep(500);
        uint[] list=new uint[10];
        if(GetConsoleProcessList(list,10)!=1||list[0]!=Process.GetCurrentProcess().Id)return;
        if(!GenerateConsoleCtrlEvent(0,0))return;
      });
      signal.IsBackground=true;signal.Start();
      return IPCheck.Main(new[]{"run","codex","--wait","6","--allow-warn"});
    }
  }
}
""", encoding="utf8")
    exe=tmp_path/"checkwait.exe"
    subprocess.run([str(cc),"/nologo","/platform:x64","/target:exe","/codepage:65001","/optimize+",
                    "/define:FIXTURE","/main:WaitOnly","/r:System.Web.Extensions.dll","/out:"+str(exe),
                    str(ld.ASSET/"manager/IPCheck.cs"),str(stub)],check=True,creationflags=subprocess.CREATE_NO_WINDOW)
    env=dict(os.environ,IP4_TEST_CHANNEL=secrets.token_hex(16))
    si=subprocess.STARTUPINFO()
    si.dwFlags|=subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow=0
    start=time.perf_counter()
    p=subprocess.run([str(exe)],env=env,creationflags=subprocess.CREATE_NEW_CONSOLE,
                     timeout=9,cwd=tmp_path,startupinfo=si)
    elapsed=time.perf_counter()-start
    txt=(tmp_path/"messages.txt").read_text("utf-8-sig")
    assert p.returncode==2 and elapsed<4 and "已取消" in txt and "未启动" in txt
