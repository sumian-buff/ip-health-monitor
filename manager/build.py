"""Build the independent graphical package verifier, installer and remover."""

from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root.parent))
from localdata import VERSION, canonical


def build(dist, *, fixture=False):
    app = dist / "IPHealthMonitor"
    if not (app / "IPHealthMonitor.exe").is_file():
        raise SystemExit("Build the desktop application first")
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    (app/"bin").mkdir(exist_ok=True)
    ipcheck=app/"bin"/"ipcheck.exe"
    if not fixture:
        if ipcheck.exists():raise SystemExit("Choose an empty staging bin")
        subprocess.run([str(compiler),"/nologo","/platform:x64","/target:exe","/codepage:65001","/optimize+",
              "/reference:System.Web.Extensions.dll","/win32icon:"+str(root.parent/"iphealth.ico"),
              "/out:"+str(ipcheck),str(root/"IPCheck.cs")],check=True)
    if not ipcheck.is_file():raise SystemExit("CLI is missing")
    metadata = dist / "installation.json"
    checks = {
        p.relative_to(app).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in app.rglob("*")
        if p.is_file()
    }
    content = canonical(dict(version=VERSION, hash=checks))
    if metadata.exists() and metadata.read_bytes() != content:
        raise SystemExit("Refusing to replace a mismatched file list")
    metadata.write_bytes(content)
    compiler = (
        Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    )
    prior = root.parent / "发行参考清单-勿用于不同构建.json"
    if hashlib.sha256(prior.read_bytes()).hexdigest() != "0a16f215fa7ada106e55f1ba0e1753c490164b4c9362ea4ce1d2152284f672db":
        raise SystemExit("RC3 migration manifest mismatch")
    args = [
        str(compiler),
        "/nologo",
        "/platform:x64",
        "/codepage:65001",
        "/optimize+",
        "/win32icon:" + str(root.parent / "iphealth.ico"),
        "/resource:" + str(metadata) + ",IPHealth.filelist",
        "/resource:" + str(prior) + ",IPHealth.rc3",
        "/reference:System.Web.Extensions.dll",
        "/reference:System.Security.dll",
        "/reference:System.Windows.Forms.dll",
        "/reference:System.Drawing.dll",
        "/reference:Microsoft.CSharp.dll",
    ]
    if fixture:
        args.extend(
            [
                "/target:exe",
                "/main:Fixture",
                "/out:" + str(dist / "ManagerFixture.exe"),
                str(root / "Fixture.cs"),
            ]
        )
    else:
        args.extend(["/target:winexe", "/out:" + str(dist / "安装管理.exe")])
    args.extend([str(root / "InstallManager.cs"),str(root / "Maintenance.cs")])
    subprocess.run(args, check=True)
    print("Manager built for", len(checks), "files")


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve(), fixture="--fixture" in sys.argv[2:])
