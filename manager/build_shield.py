"""Build the production x64 native helper. No fixture or lab code is compiled into it."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ("Native", "Policy", "Targets", "Channel", "Runtime", "Setup")


def build(destination):
    directory = Path(destination).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    exe = directory / "IPHealthShield.exe"
    module = directory / "shield_build.py"
    if exe.exists() or module.exists():
        raise SystemExit("Use an empty shield staging directory")
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    subprocess.run([str(compiler), "/nologo", "/platform:x64", "/target:winexe", "/codepage:65001",
                    "/optimize+", "/warnaserror+", "/main:IPHealth.Shield.Setup",
                    "/reference:System.Web.Extensions.dll", "/reference:System.Security.dll",
                    "/reference:System.ServiceProcess.dll", "/win32icon:" + str(ROOT / "iphealth.ico"),
                    "/out:" + str(exe), *(str(ROOT / "shield" / (x + ".cs")) for x in SOURCE)],
                   check=True)
    raw = exe.read_bytes()
    if any(v.encode("utf-16-le") in raw for v in ("IsolatedLab", "IPHealthShield41IsolatedLab",
                                                 "IPHealthShield41LocalChannelTest", "--isolated-lab")):
        raise SystemExit("A test-only identifier is present in the production helper")
    sha = hashlib.sha256(raw).hexdigest()
    module.write_text('SHA256 = "' + sha + '"\n', encoding="ascii")
    print("Shield helper prepared", len(raw), sha)


if __name__ == "__main__":
    build(sys.argv[1])
