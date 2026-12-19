"""Consistent, owner-only, offline transfer between the two published desktop builds.

This module never launches or stops a monitor. Only fixed files are exchanged.
The protected checkpoint can also be used to unwind an interrupted publication.
"""
from __future__ import annotations

import contextlib
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import sys

import psutil
import win32api
import win32event
import win32security
import winerror

import contract
import ledger
import localdata as ld
import repository as repo
import upgrade

V3, V4 = "3.2.0", "4.0.0-rc3"  # Historical 3.2 → RC3 tool only. Never consume a 4.1 package.
HASHES = {
    V3: "13aea0a132c6c9845b67ea4019ac537b8f09cd6e2fbffc2b1ed7aebe83abafee",
    V4: "0a16f215fa7ada106e55f1ba0e1753c490164b4c9362ea4ce1d2152284f672db",
}
INSTALL = "installation.json"
MAIN = "IPHealthMonitor.exe"
DB = "observations.db"
SETTINGS = "settings.json"
ID = "identity.bin"
FILES = (DB, SETTINGS, ID, "lite.bin", "lamp.json")
JOURNAL = "version-switch.bin"
EXTRA_LINK = "打开 IP 健康监测.lnk"
CAP = 512 * 1024**2


def need(condition, code="CHECK"):
    if not condition:
        raise ValueError(code)


def plain(p):
    if not p.exists():
        need(not os.path.lexists(p), "LINK")
        return
    need(not p.stat().st_file_attributes & 0x400 and p.resolve() == p.absolute(), "LINK")
    if p.is_file():
        need(p.stat().st_nlink == 1, "LINK")


def fresh(folder):
    directory = folder / ("draft-" + secrets.token_hex(8))
    directory.mkdir()
    return directory


def data(p):
    plain(p)
    return ld.filebytes(p, CAP)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def fingerprint(path):
    plain(path)
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read_box(p):
    return contract.strict_json(ld.reveal(ld.filebytes(p)).decode("utf-8"))


def save_box(p, obj):
    ld.atomic(p, ld.protect(ld.canonical(obj)))


def verify_program(path, record, version):
    """Check the reference byte-for-byte before following any relative pathname."""
    need(version in HASHES and fingerprint(record) == HASHES[version], "MANIFEST")
    manifest = ld.read_json(record)
    need(manifest["version"] == version and MAIN in manifest["hash"], "MANIFEST")
    plain(path)
    found = {}
    for folder, dirs, files in os.walk(path):
        for name in dirs:
            plain(Path(folder) / name)
        for name in files:
            f = Path(folder) / name
            rel = f.relative_to(path).as_posix()
            need(rel in manifest["hash"], "PROGRAM")
            found[rel] = fingerprint(f)
    need(found == manifest["hash"], "PROGRAM")
    return found


@contextlib.contextmanager
def single_writer(root):
    sid = win32security.ConvertSidToStringSid(ld.user_sid())
    name = "Local\\IPHealthMonitor.Show." + hashlib.sha256(sid.encode()).hexdigest()[:24]
    h = win32event.CreateEvent(None, False, False, name)
    try:
        need(win32api.GetLastError() != winerror.ERROR_ALREADY_EXISTS, "BUSY")
        for p in psutil.process_iter(["name", "exe"]):
            if (p.info.get("name") or "").casefold() == MAIN.casefold():
                exe = p.info["exe"]
                need(exe and not Path(exe).is_relative_to(root), "BUSY")
        yield
    finally:
        h.Close()


@contextlib.contextmanager
def database(path, version):
    plain(path)
    with contextlib.closing(upgrade.readonly(path)) as d:
        d.row_factory = sqlite3.Row
        d.execute("PRAGMA trusted_schema=OFF")
        need(d.execute("PRAGMA application_id").fetchone()[0] == ledger.ID and
             d.execute("PRAGMA user_version").fetchone()[0] == version, "DATABASE_VERSION")
        need(d.execute("PRAGMA journal_mode").fetchone()[0] == "delete", "LOCK")
        upgrade.check(d)
        yield d


class View(ld.LocalStore):
    """Read and validate without running LocalStore's automatic migration."""
    def __init__(self, root):
        self.root = root
        self.db, self.config, self.vault = (root / k for k in (DB, SETTINGS, ID))
        self.secret = ld.reveal(ld.filebytes(self.vault, 4096))
        need(len(self.secret) == 32, "IDENTITY")
        self.schema = ld.read_json(ld.ASSET / "config.schema.json")
        self.ddl = (ld.ASSET / "schema.sql").read_text("utf8")
        if (root / "lite.bin").exists():
            self.lite_token()

    def validate(self, version):
        with database(self.db, 301 if version == V3 else 400) as d:
            row = repo.current(d)
            for item in d.execute("SELECT ip_box,ip_key FROM ip_identity"):
                addr = ld.reveal(item[0]).decode("ascii")
                need(contract.ip_key(self.secret, addr) == item[1], "IDENTITY")
            if not row:
                need(not self.config.exists(), "CONFIG_BINDING")
                return None, None
            cfg = repo.accepted_config(d, self, row, legacy=version == V3)
            need(ld.read_json(self.config) == cfg, "CONFIG_BINDING")
            if version == V3:
                self.verify_config(upgrade.guard_config(cfg))
            else:
                repo.load(d, self)
            need(cfg["network"]["country"] == row["country"] and
                 cfg["network"]["expected_asn"] == row["expected_asn"] and
                 cfg["network"]["proxy_url"].endswith("//127.0.0.1:%d" % row["proxy_port"]), "CONFIG_BINDING")
            if cfg["sources"]["ipinfo_plan"] == "lite":
                self.lite_token()
            return tuple(row), cfg


def checked_legacy(home, folder):
    need(re.fullmatch("rollback-301-[0-9a-f]{16}", folder), "BACKUP")
    path = home / folder
    plain(path)
    manifest = ld.read_json(path / "backup.json")
    items = manifest["files"]
    need(manifest["backup"] == folder and set(items).issubset(FILES) and {ID, DB} <= set(items), "BACKUP")
    need(ld.reveal(bytes.fromhex(manifest["proof"])) == ld.canonical([folder, items]), "BACKUP")
    for k, v in items.items():
        need(fingerprint(path / k) == v, "BACKUP")
    return path


def downgrade(work, original):
    """Construct a new v301 database. Never reinterpret a 4.0 decision as a 3.1 decision."""
    active, prior = View(work), View(original)
    old_bind, cfg = prior.validate(V3)
    current, newcfg = active.validate(V4)
    need(prior.secret == active.secret and current == old_bind and current is not None, "CHANGED")
    need(newcfg == upgrade.guard_config(cfg), "CHOICES")
    with database(active.db, 400) as live:
        need(not live.execute("SELECT 1 FROM incident WHERE subject IN ('PAYPAL','WEBRTC') "
                              "UNION ALL SELECT 1 FROM manual_review WHERE subject IN ('PAYPAL','WEBRTC') "
                              "UNION ALL SELECT 1 FROM first_proof").fetchone(), "HISTORY")
        need(not live.execute("SELECT 1 FROM request_budget WHERE bucket='REPUTATION' "
                              "UNION ALL SELECT 1 FROM source_limit JOIN bucket_detail USING(bucket) "
                              "WHERE bucket='REPUTATION' AND (state<>'RUN' OR clock_hold<>0 OR "
                              "last_attempt_ms<>0 OR server_until_ms IS NOT NULL)").fetchone(), "REPUTATION")
    result = work / "compatible.db"
    need(not result.exists())
    ddl = (ld.ASSET / ("legacy" if getattr(sys, "frozen", False) else "tests") / "legacy301.sql").read_text("utf8")
    with contextlib.closing(sqlite3.connect(result, isolation_level=None)) as out:
        out.executescript(ddl)
        # 3.2.0 adds these three tables on its first open.
        out.executescript("""
        CREATE TABLE preferences(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL REFERENCES baseline,
            hash BLOB NOT NULL CHECK(length(hash)=32),payload BLOB NOT NULL,accepted_ms INTEGER NOT NULL) STRICT;
        CREATE TABLE site_enrolled(sid TEXT PRIMARY KEY,since_ms INTEGER NOT NULL,removed_ms INTEGER) STRICT;
        CREATE TABLE bucket_detail(bucket TEXT PRIMARY KEY REFERENCES source_limit,reason TEXT NOT NULL,
            clock_hold INTEGER NOT NULL CHECK(clock_hold IN (0,1)),max_delay INTEGER NOT NULL) STRICT;
        """)
        out.execute("PRAGMA trusted_schema=OFF")
        out.execute("ATTACH DATABASE ? AS newer", (str(active.db),))
        out.execute("ATTACH DATABASE ? AS original", (str(prior.db),))
        tables = ("ip_identity", "source_limit", "baseline", "incident", "activity", "observation",
                  "manual_review", "decision_snapshot", "request_budget", "notice_claim", "preferences",
                  "site_enrolled", "bucket_detail")
        with ledger.write_tx(out):
            triggers = list(out.execute("SELECT name,sql FROM main.sqlite_schema WHERE type='trigger'"))
            for key, _ in triggers:
                out.execute(f'DROP TRIGGER main."{key}"')
            for table in tables:
                source = "original" if table == "preferences" else "newer"
                where = ""
                if table in ("source_limit", "bucket_detail", "request_budget"):
                    where = " WHERE bucket<>'REPUTATION'"
                if table == "decision_snapshot":
                    where = " WHERE policy='3.1'"
                select = f' FROM {source}."{table}"{where}'
                out.execute(f'INSERT INTO main."{table}" SELECT *' + select)
                need(out.execute(f'SELECT count(*) FROM main."{table}"').fetchone() ==
                     out.execute("SELECT count(*)" + select).fetchone(), "CHECK")
            # A retry delay in v4 must also constrain the v3 manual retry path.
            out.execute("""UPDATE main.source_limit SET server_until_ms=
                (SELECT retry_at FROM newer.source_extra e WHERE e.bucket=source_limit.bucket)
                WHERE EXISTS(SELECT 1 FROM newer.source_extra e WHERE e.bucket=source_limit.bucket
                             AND e.retry_at>coalesce(server_until_ms,0))""")
            for _, sql in triggers:
                out.execute(sql)
        out.execute("DETACH DATABASE newer")
        out.execute("DETACH DATABASE original")
        upgrade.check(out)
    os.replace(result, active.db)
    ld.atomic(active.config, data(prior.config))
    need(View(work).validate(V3) == (old_bind, cfg), "CHECK")


class Switch:
    def __init__(self, media, *, home=ld.HOME, programs=ld.LOCAL/"Programs"/"IPHealthMonitor",
                 menu=ld.MENU, start=ld.START):
        self.home, self.root, self.media = home, programs, media
        self.manifest, self.journal = programs / INSTALL, home / JOURNAL
        self.entries = {"signin": (start, True), "menu": (menu, False)}
        for tag, folder in (("near", media), ("parent", media.parent)):
            self.entries[tag] = (folder / EXTRA_LINK, False)

    def path(self, tag):
        if tag == INSTALL:
            return self.manifest
        if tag in (DB, SETTINGS):
            return self.home / tag
        return self.entries[tag][0]

    def executable(self, ver):
        need(ver in HASHES)
        return self.root / ver / MAIN

    def current(self):
        for file in (self.home, self.root, self.manifest):
            plain(file)
        need(self.manifest.is_file() and (self.home / DB).is_file(), "EMPTY")
        actual = fingerprint(self.manifest)
        ver = next((k for k, v in HASHES.items() if v == actual), None)
        need(ver, "MANIFEST")
        return ver

    def admissible(self):
        for filename in FILES:
            plain(self.home / filename)
        for name in (DB+"-wal", DB+"-journal", DB+"-shm", "upgrading.json"):
            need(not os.path.lexists(self.home / name), "LOCK")

    def media_check(self):
        plain(self.media)
        return verify_program(self.media / "IPHealthMonitor", self.media / INSTALL, V4)

    def stage(self):
        record = self.media / INSTALL
        manifest = self.media_check()
        dest = self.root / V4
        plain(dest)
        if not dest.exists():
            tmp = fresh(self.root)
            try:
                for rel in manifest:
                    path = tmp / rel
                    path.parent.mkdir(exist_ok=True, parents=True)
                    ld.atomic(path, data(self.media / "IPHealthMonitor" / rel))
                verify_program(tmp, record, V4)
                tmp.rename(dest)
            finally:
                if tmp.exists():
                    plain(tmp)
                    for rel, wanted in manifest.items():
                        file = tmp / rel
                        if file.is_file() and fingerprint(file) == wanted:
                            file.unlink()
                    for folder, _, _ in os.walk(tmp, topdown=False):
                        with contextlib.suppress(OSError):
                            Path(folder).rmdir()
        verify_program(dest, record, V4)
        return record

    def backup(self, version):
        item = ld.user_dir(self.home / ("installation-backup-" + secrets.token_hex(8)))
        # While no program is running pass the real database through SQLite's integrity and lock checks.
        before = View(self.home).validate(version)
        files = {}
        for name in (*FILES, INSTALL):
            path = self.manifest if name == INSTALL else self.home / name
            if not path.exists():
                continue
            content = data(path)
            ld.atomic(item / name, content)
            files[name] = digest(content)
        need(View(item).validate(version) == before, "BACKUP")
        save_box(item / "files.bin", dict(when=ld.now(), version=version, files=files))
        return item

    def earlier(self):
        records = []
        for folder in self.home.glob("installation-backup-*"):
            if not re.fullmatch(r"installation-backup-[a-f0-9]{16}", folder.name):
                continue
            plain(folder)
            if not (folder / "binding.bin").is_file():
                continue
            binding = read_box(folder / "binding.bin")
            if binding["current"] == HASHES[V4]:
                records.append((folder.stat().st_ctime_ns, folder, binding))
        need(records, "BACKUP")
        _, folder, record = max(records, key=lambda t:t[0])
        original = checked_legacy(self.home, record["backup"])
        checked = folder / INSTALL
        verify_program(self.root / V3, checked, V3)
        return original, checked

    def links(self, ver):
        included = []
        for key, (path, tray) in self.entries.items():
            if not os.path.lexists(path):
                continue
            try:
                plain(path)
                need(ld.shortcut(path, self.executable(ver), "check", tray), "FOREIGN_LINK")
                included.append(key)
            except Exception:
                if key in ("menu", "signin"):
                    raise ValueError("FOREIGN_LINK") from None
                # Only update explicitly owned convenience shortcuts in the distribution folder.
        return included

    def frame(self, folder, work, origin, dest, record, owned):
        save = read_box(folder / "files.bin")
        wanted = {DB:work / DB, INSTALL:record}
        if (work / SETTINGS).exists():
            wanted[SETTINGS] = work / SETTINGS
        for i, key in enumerate(owned):
            prior_link = self.path(key)
            need(ld.shortcut(prior_link, self.executable(origin), "check", self.entries[key][1]), "FOREIGN_LINK")
            ld.atomic(folder / key, data(prior_link))
            new = work / ("link-%d.lnk" % i)
            need(ld.shortcut(new, self.executable(dest), "create", self.entries[key][1]))
            wanted[key] = new
        former = {k:fingerprint(folder / k) for k in wanted}
        for key, value in save["files"].items():
            need(value == fingerprint(self.manifest if key == INSTALL else self.home / key), "CHANGED")
        frame = dict(folder=folder.name, origin=origin, dest=dest, old=former,
                     new={k:fingerprint(f) for k,f in wanted.items()},
                     links={k:str(self.path(k)) for k in owned})
        save_box(folder / "restore.bin", frame)
        return wanted, frame

    def recover(self):
        plain(self.home)
        plain(self.root)
        self.admissible()
        note = read_box(self.journal)
        need(re.fullmatch(r"installation-backup-[0-9a-f]{16}", note["folder"]), "RECOVERY")
        folder = self.home / note["folder"]
        plain(folder)
        need(read_box(folder / "restore.bin") == note, "RECOVERY")
        need(set(note["old"]) == set(note["new"]) and {DB, INSTALL} <= set(note["old"]), "RECOVERY")
        original = note["origin"]
        need(note["old"][INSTALL] == HASHES[original], "RECOVERY")
        verify_program(self.root / original, folder / INSTALL, original)
        View(folder).validate(original)
        need(data(folder / ID) == data(self.home / ID), "RECOVERY")
        for key, loc in note["links"].items():
            need(key in self.entries and self.path(key) == Path(loc), "RECOVERY_LOCATION")
        # Check everything before touching anything. Stop if a user or a later instance wrote new data.
        for tag, old in note["old"].items():
            need(tag in {DB, SETTINGS, INSTALL} or tag in note["links"], "RECOVERY")
            need(fingerprint(folder / tag) == old, "RECOVERY")
            need(fingerprint(self.path(tag)) in (old, note["new"][tag]), "RECOVERY")
        for tag, old in note["old"].items():
            if fingerprint(self.path(tag)) != old:
                ld.atomic(self.path(tag), data(folder / tag))
            need(fingerprint(self.path(tag)) == old, "RECOVERY")
        View(self.home).validate(original)
        self.journal.unlink()
        return original

    def switch(self, target, hook=lambda point:None):
        need(target in HASHES)
        need(not os.path.lexists(self.journal), "RECOVERY")
        origin = self.current()
        self.admissible()
        verify_program(self.root / origin, self.manifest, origin)
        if origin == target:
            View(self.home).validate(origin)
            return target
        if target == V3:
            need(not os.path.lexists(self.home / "ipcheck-path.bin") and
                 not os.path.lexists(self.path("menu").with_name("打开检查终端.lnk")), "PATH")
        owned = self.links(origin)
        space = (self.home / DB).stat().st_size * 7 + 64*1024**2
        need(shutil.disk_usage(self.home).free > space, "NOT_ENOUGH_SPACE")
        if target == V3:
            original, record = self.earlier()
        else:
            record = self.stage()
        saved = self.backup(origin)
        work = ld.user_dir(saved / "converted")
        for name in FILES:
            if (saved / name).exists():
                ld.atomic(work / name, data(saved / name))
        hook("archive")
        obj = View(work)
        if target == V4:
            rollback = upgrade.ensure_current(obj)
            need(rollback is not None, "DATABASE_VERSION")
            rollback.rename(self.home / rollback.name)
            checked_legacy(self.home, rollback.name)
        else:
            downgrade(work, original)
        expected = obj.validate(target)
        hook("converted")
        wanted, frame = self.frame(saved, work, origin, target, record, owned)
        if target == V4:
            save_box(saved / "binding.bin", dict(backup=rollback.name, current=HASHES[V4],
                    links=[frame["new"][key] for key in owned]))
        need(not os.path.lexists(self.journal), "RECOVERY")
        save_box(self.journal, frame)
        try:
            for key in (DB, SETTINGS, *owned, INSTALL):
                if key not in wanted:
                    continue
                dst = self.path(key)
                need(fingerprint(dst) == frame["old"][key], "CHANGED")
                content = data(wanted[key])
                need(digest(content) == frame["new"][key], "CHANGED")
                ld.atomic(dst, content)
                hook(key)
                need(fingerprint(dst) == frame["new"][key])
            need(View(self.home).validate(target) == expected)
            for key in owned:
                need(ld.shortcut(self.path(key), self.executable(target), "check", self.entries[key][1]))
            verify_program(self.root / target, self.manifest, target)
            hook("verified")
            self.journal.unlink()
        except Exception:
            self.recover()
            raise
        return target
