"""Load the exact business modules from the candidate's PyInstaller PYZ, not a new checkout."""
from __future__ import annotations
import hashlib, importlib.abc,importlib.util,sys,json
from pathlib import Path

MODULES=set("advice audit claude_shield shield_bridge contract discovery dialogs engine enrichment explain gate guard incidents integration judgement lamp ledger limits localcheck localdata monitor onboarding pages pathlinks presentation repository routes sources style surface ui4 upgrade window".split())

def fingerprint(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def verify(build):
    build=Path(build).resolve(strict=True)
    media=build/"IPHealthMonitor"
    record=build/"installation.json"
    manifest=json.loads(record.read_text("utf8"))
    for k,v in manifest["hash"].items():
        path=(media/k).resolve(strict=True)
        if not path.is_relative_to(media) or fingerprint(path)!=v:raise ValueError("Candidate checksum mismatch")
    return {"version":manifest["version"],"program":manifest["hash"]["IPHealthMonitor.exe"],"manifest":fingerprint(record),"count":len(manifest["hash"])}

class BinaryModules(importlib.abc.MetaPathFinder,importlib.abc.Loader):
    def __init__(self,build):
        from PyInstaller.archive.readers import CArchiveReader
        media=Path(build).resolve(strict=True)/"IPHealthMonitor"
        self.origin=media/"_internal"
        self.pkg=CArchiveReader(str(media/"IPHealthMonitor.exe"))
        self.z=self.pkg.open_embedded_archive('PYZ.pyz')
        self.loaded=set()
    def find_spec(self,fullname,path=None,target=None):
        if fullname in MODULES and fullname in self.z.toc:
            return importlib.util.spec_from_file_location(fullname,self.origin/(fullname+".py"),loader=self)
    def create_module(self,spec):return None
    def exec_module(self,module):
        code=self.z.extract(module.__name__)
        if not code:raise ImportError("Not in candidate")
        exec(code,module.__dict__)
        self.loaded.add(module.__name__)
def activate(build):
    mark=verify(build)
    if any(k in sys.modules for k in MODULES):raise RuntimeError("Local module already loaded")
    finder=BinaryModules(build)
    sys.meta_path.insert(0,finder)
    return mark,finder
