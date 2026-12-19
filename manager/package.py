"""Create the public Windows ZIP from the reviewed manifest, never an installed tree."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "4.1.0"
ZIP = f"IPHealthMonitor-{VERSION}-Windows-x64.zip"
TOP = "IPHealth-4.1"
APP = "IPHealthMonitor"
OLD = ROOT / "发行参考清单-勿用于不同构建.json"
ADDED = {"_internal/IPHealthShield.exe", "_internal/win32/win32process.pyd",
         "_internal/win32/win32service.pyd"}
SCREENS = ("01-select", "02-confirm", "03-options", "05-protected", "06-paused")
GUIDE = "三分钟上手.html"
EXPECTED_OLD = "0a16f215fa7ada106e55f1ba0e1753c490164b4c9362ea4ce1d2152284f672db"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(base, key, sha=None):
    if (not key or "\\" in key or ":" in key or PurePosixPath(key).is_absolute()
            or any(x in ("", ".", "..") for x in key.split("/"))):
        raise ValueError("Invalid archive path")
    origin = base / key
    if origin.resolve(strict=True) != origin or not origin.is_file():
        raise ValueError("Redirected or missing file " + key)
    data = origin.read_bytes()
    if sha and digest(data) != sha:
        raise ValueError("Unexpected content in " + key)
    return data


def items(media):
    manifest = read(media, "installation.json")
    obj = json.loads(manifest)
    prior = json.loads(read(ROOT, OLD.name, EXPECTED_OLD))
    if obj["version"] != VERSION or set(obj["hash"]) != set(prior["hash"]) | ADDED:
        raise ValueError("Review all new build contents before packaging")
    conf = json.loads(read(media / APP, "_internal/config.json"))
    if (conf["profile"] != "setup" or conf["network"]["proxy_url"] or conf["network"]["country"]
            or any(conf["extras"][k] for k in ("reputation", "terminal", "proxy_autostart"))):
        raise ValueError("Non-pristine configuration")
    for asset in ("config.json", "config.schema.json", "handbook.html", "THIRD-PARTY.txt", "country.mmdb"):
        if digest(read(ROOT, asset)) != obj["hash"]["_internal/" + asset]:
            raise ValueError("Rebuild after changing " + asset)
    yield "installation.json", manifest
    yield "安装管理.exe", read(media, "安装管理.exe")
    for path, sha in sorted(obj["hash"].items()):
        yield APP + "/" + path, read(media / APP, path, sha)
    guide = read(ROOT, "docs/first-steps.html").decode("utf-8")
    yield GUIDE, guide.replace('src="screens/', 'src="图解/').replace(
        'href="../handbook.html"', 'href="用法与排错.html"').encode("utf-8")
    yield "用法与排错.html", read(ROOT, "handbook.html")
    yield "THIRD-PARTY.txt", read(ROOT, "THIRD-PARTY.txt")
    intro = read(ROOT, "docs/first-run.txt").decode("utf-8-sig").replace("\r\n", "\n")
    yield "先看这里.txt", intro.replace("\n", "\r\n").encode("utf-8-sig")
    for name in SCREENS:
        yield "图解/" + name + ".png", read(ROOT, "docs/screens/" + name + ".png")
    notices = json.loads(read(ROOT, "manager/notices.json"))
    for name, sha in notices.items():
        yield "第三方说明/" + name, read(ROOT / "第三方说明", name, sha)


def package(media, destination):
    if not __debug__:
        raise ValueError("Verification requires assertions")
    media = media.resolve(strict=True)
    if not (media / "安装管理.exe").is_file():
        raise FileNotFoundError("Missing installer")
    subprocess.run([str(media / "安装管理.exe"), "--verify-media"], check=True, timeout=120)
    full = {TOP + "/" + name: value for name, value in items(media)}
    destination.mkdir(exist_ok=False)
    temp = destination / (ZIP + ".partial")
    target = destination / ZIP
    with zipfile.ZipFile(temp, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(full.items()):
            meta = zipfile.ZipInfo(name, date_time=(2026, 12, 19, 0, 0, 0))
            meta.create_system = 0
            archive.writestr(meta, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=7)
    with zipfile.ZipFile(temp) as archive:
        if sorted(archive.namelist()) != sorted(full) or archive.testzip() is not None:
            raise ValueError("Invalid ZIP contents or CRC")
        for name, expected in full.items():
            if archive.read(name) != expected:
                raise ValueError("Changed archive member " + name)
    temp.rename(target)
    checksum = digest(target.read_bytes())
    with (destination / "SHA256SUMS.txt").open("x", encoding="ascii", newline="\n") as out:
        out.write(checksum + "  " + ZIP + "\n")
    print(len(full), "files", sum(map(len, full.values())), "bytes unpacked", target.stat().st_size,
          "bytes zipped", checksum)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    package(args.build, args.out)
