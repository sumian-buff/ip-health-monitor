"""Compare a downloaded asset to a trusted build. No remote code is executed."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit
from zipfile import ZipFile

from frozen_source import BinaryModules, verify


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_kit", ROOT / "manager/package.py")
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)


class Manual(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        assert tag not in ("script", "iframe", "object", "form", "embed", "base")
        for key, value in attrs:
            assert not key.startswith("on")
            if key in ("href", "src"):
                if urlsplit(value).scheme:
                    assert tag == "a" and urlsplit(value).scheme == "https"
                else:
                    assert not value.startswith(("\\", "/")) and ".." not in value.split("/")
                    self.refs.append(value)
            if key == "id":
                assert value not in self.ids
                self.ids.add(value)


def inspect(media, archive, dest):
    if not __debug__:
        raise ValueError("Verification requires assertions")
    assert archive.name == kit.ZIP
    expected = {kit.TOP + "/" + name: data for name, data in kit.items(media)}
    with archive.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    assert archive.with_name("SHA256SUMS.txt").read_text("ascii").strip() == checksum + "  " + archive.name
    if dest:
        dest = dest.absolute()
        assert not dest.exists() and dest.parent.is_dir() and dest.resolve() == dest
        dest.mkdir()
    # The local copy of the build and the source inventory are the trust anchors.
    # Never extract an unchecked path, symlink or extra file from a remote archive.
    with ZipFile(archive) as z:
        assert sorted(z.namelist()) == sorted(expected)
        assert len(set(k.casefold() for k in z.namelist())) == len(expected)
        for info in z.infolist():
            name = info.filename
            assert info.file_size == len(expected[name]) and not info.flag_bits & 1
            assert info.create_system == 0 and not info.external_attr & 0x400
            assert z.read(name) == expected[name]
            if name.endswith(".html"):
                html = Manual()
                html.feed(expected[name].decode("utf-8"))
                html.close()
                for ref in html.refs:
                    if ref.startswith("#"):
                        assert ref[1:] in html.ids
                    else:
                        assert (PurePosixPath(name).parent / ref).as_posix() in expected, (name, ref)
            if dest:
                path = dest / name
                assert path.resolve() == path and path.is_relative_to(dest)
                path.parent.mkdir(exist_ok=True, parents=True)
                with path.open("xb") as out:
                    out.write(expected[name])
        assert z.testzip() is None
    member = kit.TOP + "/" + kit.APP + "/"
    settings = json.loads(expected[member + "_internal/config.json"])
    assert settings["network"]["pin_source"] == "unbound" and not settings["network"]["allow_direct"]
    assert settings["sources"]["credential_ref"] is None and settings["privacy"]["send_diagnostics"] is False
    assert not settings["extras"]["protection"] and not settings["extras"]["terminal"]
    assert {PurePosixPath(key).name for key in expected if key.lower().endswith(".exe")} == {
        "安装管理.exe", "IPHealthMonitor.exe", "IPHealthShield.exe", "ipcheck.exe"}
    assert not any(PurePosixPath(name).suffix.lower() in (".db", ".bin", ".log", ".lnk", ".pfx", ".key", ".py", ".pdb")
                   or PurePosixPath(name).name in ("settings.json", "status.json", "lamp.json") for name in expected)
    folder = dest / kit.TOP if dest else media
    mark = verify(folder)
    source = BinaryModules(folder)
    flags = ["IPHealthShield41IsolatedLab", "IPHealthShield41LocalChannelTest", "--isolated-lab",
             "IP4_TEST_SERVER", "IPHealth4Fixture.", "IP4_TEST_CHANNEL", "ManagerFixture.exe"]
    for path in (str(Path.home()), str(ROOT), os.environ.get("COMPUTERNAME", "")):
        if len(path) >= 7:
            flags.extend([path, path.replace("\\", "/"), path.replace("\\", "\\\\")])
    patterns = {s.encode(enc).lower() for s in flags for enc in ("utf-8", "utf-16-le")}
    def scan(label, blob):
        folded = blob.lower()
        if any(pat in folded for pat in patterns):
            raise ValueError("Private path or test marker in " + label)
    for name, data in expected.items():
        scan(name, data)
        if name.endswith(".zip"):
            with ZipFile(io.BytesIO(data)) as sub:
                for n in sub.namelist():
                    scan(n, sub.read(n))
    for k in source.z.toc:
        value = source.z.extract(k, raw=True)
        if value:
            scan(k, value)
    for k in source.pkg.toc:
        if not k.endswith(".pyz"):
            scan(k, source.pkg.extract(k))
    print(json.dumps(dict(build=mark, files=len(expected), modules=len(source.z.toc), sha256=checksum,
                          all_bytes_match=True, local_links="ok", private_markers=0, default_opt_in=False)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--zip", type=Path, required=True)
    parser.add_argument("--extract", type=Path)
    params = parser.parse_args()
    inspect(params.build.resolve(strict=True), params.zip.resolve(strict=True), params.extract)
