"""Single state owner. UI messages, network callbacks and local events are serialised here."""

from __future__ import annotations

import copy
import os
import queue
import random
import secrets
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import contract
import guard
import incidents
import judgement
import ledger
import limits
import localcheck
import localdata as ld
import repository as repo
import routes
import sources
import surface


class Host:
    read = staticmethod(guard.sample)
    inspect = staticmethod(localcheck.inspect)
    watch = staticmethod(routes.Watch)
    send = staticmethod(sources.run)
    startup = staticmethod(ld.set_startup)
    names = "production"


class Engine(threading.Thread):
    def __init__(self, root=ld.HOME, host=Host):
        super().__init__(name="IPHealth.Engine", daemon=True)
        self.root, self.host = Path(root), host
        self.inbox = queue.Queue(maxsize=64)
        self.events = queue.Queue(maxsize=128)
        self.wake = threading.Event()
        self.closing = threading.Event()
        self.invalidate = threading.Event()
        self.cancel = threading.Event()
        self.storage = None
        self.worker = None
        self.flight = None
        self.latest = {}
        self.model_version = 0
        self.records = {}
        self.loop_count = 0
        self.errors = 0
        self.attempts = 0
        self.last_error = None
        self.next_command = 0
        self.last_status = 0
        self.last_signature = None
        self.startup_problem = False
        self.at_boot = ld.now()

    def post(self, cmd, **args):
        if cmd == "stop":
            self.closing.set()
            self.cancel.set()
        elif cmd in ("resume", "network"):
            self.invalidate.set()
            self.cancel.set()
        else:
            try:
                self.inbox.put_nowait((cmd, args))
            except queue.Full:
                return False
        self.wake.set()
        return True

    def emit(self, topic, **kw):
        try:
            self.events.put_nowait((topic, kw))
        except queue.Full:
            pass

    def db(self, fn, *a, **kw):
        return self.worker.submit(fn, *a, **kw).result(timeout=12)

    def start_store(self):
        self.storage = ld.LocalStore(self.root)
        self.worker = ledger.LedgerWorker(self.storage.db, self.storage.ddl)
        self.worker.ready.result(timeout=8)
        self.pin, self.cfg, rollback = self.db(repo.prepare, self.storage, ld.now())
        self.pin_version = self.pin["rev"] if self.pin else 0
        self.monitored_settings = self.config_stamp()
        self.watch = self.host.watch()
        if hasattr(self.watch,"wake"):self.watch.wake=self.wake
        self.last_good = self.db(repo.last_good, self.pin) if self.pin else {}
        self.opened = self.db(incidents.active)
        self.guard_notice = incidents.GuardNotices()
        self.g = {}
        self.net = {}
        self.last_guard_key = None
        self.last_instances = None
        self.last_topology = None
        self.last_route = None
        self.last_local_state = None
        self.guard_mismatch = False
        self.status_stamp = None
        self.last_frame = None
        self.next_guard = self.next_local = self.next_slow = self.next_reminder = 0
        self.due = {}
        self.next_clean = ld.now() + ledger.DAY_MS
        self.refresh_history = True
        self.last_tick = (time.monotonic(), time.time())
        self.deadlines = {}
        self.last_button = 0
        self.preview = None
        self.offers = {}
        self.clock_bad = rollback
        self.lamp_layout = ld.read_layout(self.root)
        self.clock_service = {}
        self.update_limits()
        self.new_epoch()
        self.check_startup()
        self.last_error = None

    def config_stamp(self):
        if not self.storage.config.exists():
            return None
        s = self.storage.config.stat()
        return s.st_mtime_ns, s.st_size, s.st_ino

    def check_startup(self):
        self.startup_problem = False
        if self.host.names == "production":
            self.clock_service = ld.clock_info()
        if self.pin and getattr(sys, "frozen", False) and self.host.names == "production":
            try:
                self.startup_problem = (
                    ld.shortcut(ld.START, sys.executable) != self.cfg["startup"]["user_sign_in"]
                )
            except Exception:
                self.startup_problem = True

    def new_epoch(self):
        self.cancel.set()
        self.cancel = threading.Event()
        self.epoch = secrets.token_bytes(16)
        self.epoch_ticks = time.time_ns() // 100
        self.stable_at = time.monotonic() + 5
        self.samples = {}
        self.first_good = None
        self.pending = []
        self.batch = None
        self.batch_deadline = 0
        self.epoch_changed = True
        self.active = {}
        self.next_auto = {k: 0.0 for k in sources.BUCKETS}
        self.next_local = self.next_guard = self.next_slow = 0
        self.last_frame = None
        self.publish_due = 0
        self.bound_confirmation = None

    def update_limits(self):
        at = ld.now()
        m = time.monotonic()
        wall = {k: at + max(0, round((v - m) * 1000)) if v > m else 0 for k, v in self.deadlines.items()}
        self.limit = self.db(limits.overview, at, self.cfg, wall)
        for k, s in self.limit.items():
            if s["next"] > at:
                self.deadlines[k] = max(self.deadlines.get(k, 0), m + (s["next"] - at) / 1000)
        if self.cfg["sources"]["ipinfo_plan"] == "lite":
            try:
                self.storage.lite_token()
            except Exception:
                self.limit["IPINFO"].update(blocked=True, token=True, reason="TOKEN")
        self.next_limits = m + 30

    def read_local(self, full=False):
        t = time.monotonic()
        g = self.host.read()
        key = (
            self.storage.digest("cfg", guard.settings_key(g["cfg"]))
            if guard.approved(g["cfg"])
            else None
        )
        reason = None
        if key:
            if self.last_guard_key and key != self.last_guard_key:
                reason = "CONFIG"
            self.last_guard_key = key
        if g["instances"]:
            if self.last_instances and self.last_instances != g["instances"]:
                reason = "INSTANCE"
            self.last_instances = g["instances"]
        self.g = g
        if self.pin and g.get("probe", 0) >= self.epoch_ticks and g.get("seen"):
            mismatch = g["seen"] != self.pin["ip"]
            if mismatch:
                self.first_good = None
                self.samples = {}
                self.pending = []
                self.cancel.set()
            elif self.guard_mismatch:
                reason = "GUARD_RETURN"
            self.guard_mismatch = mismatch
        self.next_guard = t + self.cfg["guard"]["poll_ms"] / 1000
        event = self.watch.event.is_set()
        if event:
            self.watch.event.clear()
        if event or reason or full or t >= self.next_local or not self.net:
            cf = self.config_stamp()
            if cf != self.monitored_settings:
                pin, cfg = self.db(repo.load, self.storage)
                if pin != self.pin or cfg != self.cfg:
                    raise ValueError("CONFIG_MISMATCH")
                self.monitored_settings = cf
            net = self.host.inspect(
                g["cfg"], self.storage.digest, prior=self.net or None, full=t >= self.next_slow or full
            )
            if net.get("topology"):
                if self.last_topology and self.last_topology != net["topology"]:
                    reason = "NETWORK"
                self.last_topology = net["topology"]
            if net.get("route"):
                if self.last_route and self.last_route != net["route"]:
                    reason = "CONFIG"
                self.last_route = net["route"]
            if self.last_local_state and net["status"] != self.last_local_state:
                reason = "NETWORK"
            self.last_local_state = net["status"]
            self.net = net
            self.next_local = t + 10
            if t >= self.next_slow:
                self.next_slow = t + 60
        if reason:
            self.new_epoch()

    def frame(self):
        m = time.monotonic()
        pin, proxy, reason = localcheck.match(self.pin, self.net, self.g, self.epoch_ticks)
        report = self.g.get("report", "UNKNOWN")
        if report == "REPORTED" and (
            self.g.get("expires", 0) <= m or self.g.get("probe", 0) < self.epoch_ticks
        ):
            report = "UNKNOWN"
        if m - self.net.get("stamp", 0) > 12 and proxy == "OK":
            proxy = "UNKNOWN"
            reason = "LOCAL_INCOMPLETE"
        if reason == "OK" and report != "REPORTED":
            reason = "GUARD"
        if reason == "OK" and m < self.stable_at:
            reason = "STABILIZE"
        if self.clock_bad and reason == "OK":
            reason = "CLOCK_HOLD"
        valid = pin == "OK" and proxy == "OK" and m >= self.stable_at and not self.invalidate.is_set()
        return dict(
            cfg=self.cfg,
            revision=self.pin_version or None,
            guard=report,
            pin_state=pin,
            proxy=proxy,
            epoch=self.epoch,
            valid=valid,
            reason=reason,
            mono=m,
            at=ld.now(),
            samples=dict(self.samples),
            bypass=self.net.get("bypass", []),
            v6=self.net.get("v6", "UNKNOWN"),
            due=self.due,
        )

    def ready(self, frame, trial=False):
        return (
            not self.closing.is_set()
            and not self.invalidate.is_set()
            and frame["valid"]
            and frame["guard"] == "REPORTED"
            and (frame["reason"] == "OK" or (trial and frame["reason"] == "CLOCK_HOLD"))
        )

    def reload_history(self):
        self.records = self.db(repo.histories)
        self.refresh_history = False

    def reminders(self):
        self.due, new = self.db(incidents.reminders, self.storage, self.pin, self.cfg, ld.now())
        self.next_reminder = time.monotonic() + 60
        if new:
            labels = incidents.names(self.cfg)
            self.emit("notice", title="有新的人工复核", body="、".join(labels[k] for k in new[:5]))

    def update_issues(self, new):
        old = {r["id"]: r for r in self.opened}
        self.opened = new
        changed = [
            r
            for r in new
            if r["subject"] != "CLAUDE_GUARD"
            and (r["id"] not in old or old[r["id"]]["severity"] != r["severity"])
        ]
        done = {k for k, r in old.items() if r["subject"] != "CLAUDE_GUARD"} - {r["id"] for r in new}
        if changed:
            r = changed[0]
            self.emit(
                "notice",
                title=incidents.label(r, self.cfg) + " · " + surface.SIGNAL[r["severity"]],
                body=incidents.REASONS.get(r["reason"], "请查看变化记录"),
            )
        elif done:
            self.emit("notice", title="已更新异常记录", body="相关事件已结案，其余检查仍独立判定。")

    def transition(self, frame):
        x, d, _ = judgement.view(frame, self.opened)
        key = (self.epoch, d, judgement.reasons(frame, x, self.opened))
        if self.last_frame != key:
            result = self.db(
                judgement.local_transition,
                self.storage,
                self.pin,
                frame,
                frame["at"],
                self.epoch_changed,
            )
            self.update_issues(result)
            x, d, _ = judgement.view(frame, self.opened)
            self.last_frame = (self.epoch, d, judgement.reasons(frame, x, self.opened))
            self.epoch_changed = False
            self.refresh_history = True
            self.publish_due = 0

    def remaining(self, k):
        return max(
            0,
            self.next_auto.get(k, 0) - time.monotonic(),
            self.deadlines.get(k, 0) - time.monotonic(),
            (self.limit[k]["next"] - ld.now()) / 1000,
        )

    def plan(self, manual=False, trial=None):
        if self.flight or self.pending or not self.pin or self.cancel.is_set():
            return False
        if not self.ready(self.frame(), bool(trial)):
            return False
        if manual or trial:
            self.update_limits()
        clock_pair = manual and trial == "CLOCK_PAIR"
        if clock_pair:
            # Each source must qualify individually. No bulk release of a security
            # hold, a technical pause or a server-imposed deadline.
            for k in ("CF", "IPINFO"):
                s = self.limit[k]
                if s["state"] not in {"RUN", "CLOCK_HOLD"} or s.get("token"):
                    return False
        trials = set()
        allowed = []
        for site in sources.targets(self.cfg):
            k = sources.BUCKET[site]
            s = self.limit[k]
            if clock_pair and k == "PROXY_V6":
                continue
            is_trial = k == trial or (clock_pair and (s["state"] == "CLOCK_HOLD" or bool(s["clock"])))
            if s.get("token") or (s["blocked"] and not is_trial):
                continue
            if self.clock_bad and not trial:
                continue
            if k == "PROXY_V6" and trial and trial != k:
                continue
            if max(s["next"] - ld.now(), (self.deadlines.get(k, 0) - time.monotonic()) * 1000) > 0:
                continue
            if manual or trial or self.remaining(k) == 0:
                allowed.append((site, is_trial))
                if is_trial:
                    trials.add(k)
        if not manual and not trial and allowed:
            # Re-evaluate both on the next pass even if a deadline has just become due.
            geo = {sources.BUCKET[site] for site, _ in allowed} & {"CF", "IPINFO"}
            if geo:
                for k in {"CF", "IPINFO"} - geo:
                    if not self.limit[k]["blocked"] and self.remaining(k) <= 30:
                        return False
        if clock_pair and (len(allowed) != 2 or not trials):
            return False
        if trial and not trials:
            return False
        if not allowed:
            return False
        self.pending = allowed
        self.batch = secrets.token_bytes(16)
        self.dispatch_at = time.monotonic()
        # Bound the lifetime of unspent work. Pairing still checks actual completion times.
        self.batch_deadline = self.dispatch_at + 60
        return True

    def allowed_target(self,site):
        return True

    def launch(self):
        if self.flight or not self.pending or time.monotonic() < self.dispatch_at:
            return
        self.read_local(full=True)
        if not self.pending:
            return
        site, trial = self.pending[0]
        f = self.frame()
        if f["mono"] >= self.batch_deadline or self.cancel.is_set():
            self.pending = []
            return
        if not self.ready(f, trial):
            if (
                f["valid"]
                and f["guard"] == "UNKNOWN"
                and f["reason"] == "GUARD"
                and not self.closing.is_set()
            ):
                # A short gap between fresh reports may straddle two serial requests.
                # Keep only the unspent part of this batch. No reservation while waiting.
                self.dispatch_at = f["mono"] + 1
                return
            self.pending = []
            return
        if not self.allowed_target(site):
            self.pending=[]
            self.publish_due=0
            return
        self.pending.pop(0)
        k = sources.BUCKET[site]
        if site == "IPINFO_LITE":
            try:
                token = self.storage.lite_token()
            except Exception:
                self.update_limits()
                return
        else:
            token = None
        src = self.cfg["sources"]
        timeout = 4 if k == "PROXY_V6" else src["timeout_s"]
        request = dict(
            epoch=self.epoch,
            revision=self.pin_version,
            route_key=self.pin["route"],
            ip_key=self.pin["key"],
            source=site,
            protocol=self.pin["protocol"],
            target=sources.URL[site],
            request_id=secrets.token_bytes(16),
            batch=self.batch,
            trial=trial,
        )
        at = ld.now()
        wait = max(0, self.deadlines.get(k, 0) - time.monotonic())
        reserved = self.db(
            limits.reserve, request, at, self.cfg, trial=trial, deadline=at + round(wait * 1000)
        )
        if not reserved:
            self.update_limits()
            return
        self.attempts += 1
        self.deadlines[k] = time.monotonic() + (21600 if k == "PROXY_V6" else src["manual_min_s"])
        self.next_auto[k] = time.monotonic() + (
            21600 if k == "PROXY_V6" else src["geo_interval_min"] * 60
        )
        if k in ("CF", "IPINFO"):
            other = "CF" if k == "IPINFO" else "IPINFO"
            # Never advance an existing timer. A split batch must not repeat forever.
            if self.next_auto[other] > time.monotonic() and not self.limit[other]["blocked"]:
                self.next_auto[other] = self.next_auto[k] = max(
                    self.next_auto[other], self.next_auto[k]
                )
        self.active[site] = request
        if self.watch.event.is_set() or not self.ready(self.frame(), trial):
            self.update_limits()
            self.pending = []
            return
        self.flight = (
            self.pool.submit(
                self.host.send,
                dict(request),
                self.pin["ip"],
                self.pin["port"],
                timeout,
                src["geo_interval_min"],
                token,
                self.cancel,
            ),
            self.cancel,
            request,
        )
        self.flight[0].add_done_callback(lambda _:self.wake.set())
        self.update_limits()
        self.publish_due = 0

    def finish(self, stopping=False):
        if not self.flight or not self.flight[0].done():
            return
        future, cancel, request = self.flight
        self.flight = None
        sample = future.result()
        self.dispatch_at = time.monotonic() + random.uniform(0.15, 0.30)
        source = request["source"]
        k = sources.BUCKET[source]
        if not stopping:
            self.read_local(full=True)
        if sample.get("received") is not None:
            ttl = 21600 if k == "PROXY_V6" else self.cfg["sources"]["geo_ttl_min"] * 60
            sample["expires"] = sample["received"] + ttl
            sample["outcome"] = sample["kind"]
        frame = self.frame()
        if (
            stopping
            or cancel.is_set()
            or sample["kind"] == "CANCELLED"
            or not contract.current_attempt(sample, self.active.get(source, {}), time.monotonic())
            or sample.get("batch") != self.batch
            or sample.get("epoch") != self.epoch
            or not frame["valid"]
            or self.watch.event.is_set()
        ):
            self.db(limits.stale_result, sample, ld.now())
            self.update_limits()
            return
        if source=="IPQUERY":
            return self.accept_reputation(sample)
        frame["samples"][source] = sample
        try:
            changed = self.db(
                judgement.accept, self.storage, self.pin, frame, sample, self.first_good, cancel
            )
        except InterruptedError:
            self.db(limits.stale_result, sample, ld.now())
            changed = None
        if changed and not cancel.is_set() and self.epoch == sample["epoch"]:
            opened, self.first_good, circuit, sample = changed
            sample.pop("seen_ip", None)
            self.samples[source] = sample
            self.after_check(sample,frame,opened)
            if sample.get("trial") and sample["kind"] == "OK":
                self.clock_bad = False
            if sample["kind"] == "OK" and sample.get("country") == self.cfg["network"]["country"]:
                self.last_good[source] = sample["captured"]
            if circuit:
                bucket, new, why = circuit
                if new == "SERVER_HOLD":
                    self.next_auto[k] = 0
                self.emit(
                    "notice",
                    title=surface.NAMES[bucket] + " · " + surface.PAUSES[new],
                    body=surface.CODES.get(why, "请查看核验详情"),
                )
            if sample["kind"] == "OK" and k == "PROXY_V6":
                notice = self.storage.digest("v6", self.pin["key"].hex(), sample.get("seen_alias", ""))
                if self.db(ledger.claim_notice, "PROXY_V6", notice, ld.now()):
                    self.emit("notice", title="代理报告了公网 IPv6", body="请单独复核该出口的归属。")
            self.update_issues(opened)
            self.refresh_history = True
            x, d, _ = judgement.view(frame, opened)
            self.last_frame = (self.epoch, d, judgement.reasons(frame, x, opened))
            self.publish_due = 0
        self.update_limits()

    def after_check(self,sample,frame,opened):
        pass

    def propose(self):
        self.read_local(full=True)
        ips = guard.approved(self.g["cfg"])
        if not ips or not self.g.get("stable") or self.net.get("status") != "OK":
            self.emit("message", text="本机代理、TUN 或守护配置尚未核实。请检查详情后重试。")
            return
        stamp = secrets.token_hex(12)
        self.bound_confirmation = (
            stamp,
            ips,
            self.net["route"],
            self.net["settings"],
            time.monotonic() + 90,
        )
        self.emit(
            "offer",
            stamp=stamp,
            choices=[ld.masked(x) for x in ips],
            current=ips.index(self.pin["ip"]) if self.pin and self.pin["ip"] in ips else -1,
            port=self.net["port"],
            tun=self.net["tun_alias"],
            startup=self.cfg["startup"]["user_sign_in"],
            asn=self.cfg["network"]["expected_asn"],
        )

    def candidate(self, a):
        offer = self.bound_confirmation
        if (
            not offer
            or offer[0] != a["stamp"]
            or time.monotonic() > offer[4]
            or not 0 <= a["index"] < len(offer[1])
        ):
            raise ValueError("STALE_APPROVAL")
        return offer[1][a["index"]]

    def apply_offer(self, a):
        ip = self.candidate(a)
        stamp, ips, route, settings, deadline = self.bound_confirmation
        self.read_local(full=True)
        if (
            self.net.get("route") != route
            or self.net.get("settings") != settings
            or guard.approved(self.g["cfg"]) != ips
            or not self.bound_confirmation
        ):
            raise ValueError("STALE_APPROVAL")
        cfg = copy.deepcopy(self.cfg)
        cfg["network"].update(
            proxy_url=f"http://127.0.0.1:{self.net['port']}",
            tun_alias=self.net["tun_alias"],
            expected_asn=a.get("asn"),
        )
        cfg["startup"]["user_sign_in"] = a["startup"]
        self.pin, self.cfg = self.db(
            repo.bind, self.storage, cfg, self.pin, ip, self.g, self.net, ld.now(), confirmed=True
        )
        self.pin_version = self.pin["rev"]
        self.guard_mismatch = False
        self.last_good = self.db(repo.last_good, self.pin)
        self.monitored_settings = self.config_stamp()
        self.opened = self.db(incidents.active)
        self.new_epoch()
        self.next_reminder = 0
        self.update_limits()
        self.sync_link()
        self.emit("message", text="已确认固定出口。正在等待本轮新证据。")

    def sync_link(self):
        try:
            self.host.startup(self.cfg["startup"]["user_sign_in"])
            self.check_startup()
        except Exception:
            self.startup_problem = True
            self.emit("message", text="启动快捷方式未能同步。遇到非本程序创建的快捷方式时会保留原文件。")

    def apply_settings(self, cfg, token=None):
        if not self.pin:
            raise ValueError("NO_BASELINE")
        self.storage.verify_config(cfg)
        old = self.cfg
        if cfg["sources"]["ipinfo_plan"] == "lite":
            if token:
                self.storage.save_token(token)
            else:
                try:
                    self.storage.lite_token()
                except Exception:
                    raise ValueError("TOKEN") from None
        elif token:
            raise ValueError("TOKEN")
        self.pin, self.cfg = self.db(repo.change_settings, self.storage, cfg, self.pin, ld.now())
        self.monitored_settings = self.config_stamp()
        if cfg["startup"]["user_sign_in"] != old["startup"]["user_sign_in"] or self.startup_problem:
            self.sync_link()
        if cfg["sources"] != old["sources"] or cfg["ipv6"] != old["ipv6"] or token:
            self.new_epoch()
        self.update_limits()
        self.next_reminder = 0
        self.refresh_history = True
        self.emit("settings_saved")

    def command(self, cmd, a):
        if cmd == "inspect":
            self.next_local = 0
            self.next_guard = 0
        elif cmd == "lamp_layout":
            try:
                self.lamp_layout = ld.save_layout(self.root, a["pos"])
            except (KeyError, OSError, ValueError):
                self.emit("message", text="桌面灯位置未能保存。监测继续运行。")
        elif cmd == "confirmed_clock":
            if a.get("confirmed") is not True or a.get("epoch") != self.epoch.hex()[:12]:
                raise ValueError("STALE_APPROVAL")
            self.read_local(full=True)
            if a.get("epoch") != self.epoch.hex()[:12]:
                raise ValueError("STALE_APPROVAL")
            self.update_limits()
            held = any(self.limit[k]["clock"] or self.limit[k]["state"] == "CLOCK_HOLD"
                       for k in ("CF", "IPINFO"))
            if self.plan(manual=True, trial="CLOCK_PAIR" if held else None):
                self.emit("message", text="已安排复验。等待有效结果后再更新灯色。")
            else:
                self.emit("message", text="暂时不能复验。请查看两张来源卡片的详情、最早重试时间与守护状态。")
        elif cmd == "refresh":
            if time.monotonic() - self.last_button < 10:
                return
            self.last_button = time.monotonic()
            self.read_local(full=True)
            if self.plan(manual=True):
                self.emit("message", text="已安排核验。")
            else:
                self.emit(
                    "message", text="已重新读取本机状态。正在核验、等待新证据或来源冷却时不会重复请求。"
                )
        elif cmd == "trial":
            self.read_local(full=True)
            if not self.plan(manual=True, trial=a["bucket"]):
                self.emit("message", text="目前仍受网络状态、冷却或额度限制。暂停状态保留。")
        elif cmd == "bind":
            self.apply_offer(a)
        elif cmd == "offer":
            self.propose()
        elif cmd == "candidate":
            self.emit("candidate", ip=self.candidate(a), stamp=a["stamp"], index=a["index"])
        elif cmd == "show_pin" and self.pin:
            self.emit("show_pin", ip=self.pin["ip"])
        elif cmd == "prefs":
            self.apply_settings(**a)
        elif cmd in ("review", "resolve", "ack"):
            if cmd == "review":
                if a.pop("revision", 0) != self.pin_version:
                    raise ValueError("STALE_APPROVAL")
                self.db(incidents.manual, self.storage, self.pin, self.cfg, at=ld.now(), **a)
            if cmd == "resolve":
                self.db(incidents.resolve, at=ld.now(), **a)
            if cmd == "ack":
                self.db(incidents.acknowledge, at=ld.now(), **a)
            self.update_issues(self.db(incidents.active))
            self.next_reminder = 0
            self.refresh_history = True
            self.emit(
                "message",
                text={
                    "review": "已保存本机复核记录。",
                    "resolve": "已按所选证据结案。",
                    "ack": "已读，原异常继续保留。",
                }[cmd],
            )
        elif cmd == "export":
            include = a.get("include", False)
            payload = self.db(repo.export, self.storage, a.get("alias_name"), include=include)
            nonce = secrets.token_hex(12)
            self.preview = (nonce, payload, include, time.monotonic() + 120)
            self.emit("preview", nonce=nonce, payload=payload, include=include)
        elif cmd == "save_report":
            if not self.preview or self.preview[0] != a["nonce"] or time.monotonic() > self.preview[3]:
                raise ValueError("PREVIEW_EXPIRED")
            nonce, payload, include, expires = self.preview
            self.preview = None
            try:
                self.db(repo.save_report, self.storage, a["path"], payload, include, ld.now())
            except OSError:
                self.emit("message", text="未保存。请选择有写入权限的本机目录和新文件名。")
            else:
                self.emit("message", text="报告已保存到所选位置。")
            self.refresh_history = True
        elif cmd == "clear_preview":
            self.preview = None
        elif cmd == "history":
            self.refresh_history = True
        self.publish_due = 0

    def augment(self,model,frame):
        pass

    def publish(self, frame):
        if self.refresh_history:
            self.reload_history()
        model = surface.model(
            frame,
            self.pin,
            self.net,
            self.g,
            self.limit,
            self.opened,
            self.last_good,
            bool(self.pending or self.flight),
            self.first_good,
            {k: self.remaining(k) for k in sources.BUCKETS},
        )
        model.update(
            timestamp=time.monotonic(),
            startup_problem=self.startup_problem,
            history=self.records,
            last_button=self.last_button,
            can_check=self.ready(frame),
            version=ld.VERSION,
            lamp_layout=self.lamp_layout,
            clock_service=self.clock_service,
        )
        self.augment(model,frame)
        self.latest = model
        self.model_version += 1
        self.publish_due = time.monotonic() + 0.75
        sig = (
            model["epoch"],
            model["colors"]["tray"],
            model["reason"],
            model["measuring"],
            tuple((r["source"], r["kind"], r["change"]) for r in model["series"]),
            model.get("enhanced",{}).get("fingerprint"),
            len(model["issues"]),
        )
        if sig != self.last_signature or time.monotonic() - self.last_status >= 60:
            report = dict(
                version=ld.VERSION,
                pid=os.getpid(),
                boot_ms=self.at_boot,
                at=ld.now(),
                mode=self.host.names,
                epoch=model["epoch"],
                bound=model["pin"],
                rev=model["rev"],
                address=model["address"],
                colors=model["colors"],
                headline=model["text"][0],
                reason=model["reason"],
                identity=model["identity"],
                guard_probe=model["last_probe"],
                topology=model["x"]["v6"],
                issues=[r["reason"] for r in model["issues"]],
                startup_problem=self.startup_problem,
                samples=[
                    dict(
                        source=r["source"],
                        outcome=r["kind"],
                        country=r.get("country"),
                        asn=r.get("asn"),
                        captured=r.get("captured"),
                        used=r["limit"]["count"],
                        state=r["limit"]["state"],
                    )
                    for r in model["series"]
                ],
                loop_count=self.loop_count,
                attempts=self.attempts,
                errors=self.errors,
            )
            ld.atomic(self.storage.status, ld.canonical(report))
            self.last_status = time.monotonic()
            self.last_signature = sig

    def cycle(self):
        self.loop_count += 1
        m, u = time.monotonic(), time.time()
        sm, su = self.last_tick
        self.last_tick = (m, u)
        jump = abs((u - su) - (m - sm)) > 5
        if jump:
            self.clock_bad = True
            self.db(limits.clock_hold, ld.now())
            self.update_limits()
            self.emit("notice", title="系统时间有变化", body="请核对实际时间，再点「已校时，复验」，第二轮会自动进行。")
        if jump or m - sm > 12 or self.invalidate.is_set():
            self.invalidate.clear()
            self.new_epoch()
        if m >= self.next_guard or m >= self.next_local or self.watch.event.is_set():
            self.read_local()
        if self.flight:
            self.finish()
        if self.preview and self.preview[-1] < m:
            self.preview = None
        for _ in range(8):
            try:
                cmd, a = self.inbox.get_nowait()
            except queue.Empty:
                break
            try:
                self.command(cmd, a)
            except ValueError as ex:
                code = ex.args[0] if ex.args and isinstance(ex.args[0], str) else "INVALID"
                if code in ("CONFIG_MISMATCH", "CONFIG_BINDING", "DATABASE_VERSION", "IDENTITY"):
                    raise
                self.emit(
                    "message",
                    text={
                        "TOKEN": "请填写有效的 IPinfo Lite 专用凭据。",
                        "STALE_APPROVAL": "配置已变化或确认已过期，请重新核对。",
                        "NO_BASELINE": "请先确认固定出口。",
                        "REPORT_PATH": "请选择新的本机 JSON 文件名。",
                        "PREVIEW_EXPIRED": "预览已过期，请重新生成。",
                        "COUNTRY": "国家代码与所选结果不一致。",
                        "SITE_DUPLICATE": "站点名称重复。",
                        "MANUAL_ONLY": "只有尚未关闭的人工异常可以结案。",
                    }.get(code, "内容未通过校验，未应用此操作。"),
                )
        if m >= self.next_reminder:
            self.reminders()
        if m >= self.next_limits:
            self.update_limits()
            self.check_startup()
        if ld.now() >= self.next_clean and not self.clock_bad:
            self.db(repo.clean, ld.now())
            self.next_clean = ld.now() + ledger.DAY_MS
            self.refresh_history = True
        f = self.frame()
        self.transition(f)
        iid = next((r["id"] for r in self.opened if r["subject"] == "CLAUDE_GUARD"), None)
        alert = self.guard_notice.observe(f["guard"], iid, self.g.get("identity"), f["mono"])
        if alert == "IDENTITY":
            self.emit(
                "notice", title="Claude 守护身份不符", body="进程信息与守护文件不匹配，请查看本机详情。"
            )
        elif alert == "PAUSED":
            self.emit(
                "notice",
                title="Claude 守护报告暂停",
                body="已持续至少 5 秒。请检查守护状态，这不代表 IP 地区变化。",
            )
        elif alert == "RECOVERED":
            self.emit(
                "notice", title="Claude 守护报告已恢复", body="本次暂停已记录，出口和地区仍独立判断。"
            )
        if not self.pending and not self.flight:
            self.plan()
        if self.pending:
            self.launch()
        if time.monotonic() >= self.publish_due:
            self.publish(self.frame())

    def fault(self, exc):
        self.cancel.set()
        self.errors += 1
        known = (
            "CONFIG_MISMATCH",
            "CONFIG_SCHEMA",
            "CONFIG_BINDING",
            "KEY_MISSING",
            "IDENTITY",
            "DATABASE_MISSING",
            "DATABASE_VERSION",
            "BASELINE_MISSING",
            "DATABASE_INTEGRITY",
            "NETWORK_BINDING",
            "UNSAFE_HOME",
        )
        code = exc.args[0] if exc.args and exc.args[0] in known else type(exc).__name__
        self.last_error = code
        self.latest = dict(
            error=code,
            can_repair=bool(self.worker and self.storage and self.storage.db.exists()),
            timestamp=time.monotonic(),
        )
        self.model_version += 1
        if self.storage:
            try:
                ld.atomic(
                    self.storage.status, ld.canonical(dict(at=ld.now(), error=code, pid=os.getpid()))
                )
            except Exception:
                pass
        if self.host.names != "production":
            self.emit("test_error", exc=exc)
        if self.errors == 1:
            self.emit("notice", title="本地监测已暂停", body="记录或配置暂不可用，请在主窗口查看。")

    def stop_store(self):
        self.cancel.set()
        if getattr(self, "watch", None):
            self.watch.close()
            self.watch = None
        if self.flight:
            try:
                self.flight[0].result(timeout=11)
                self.finish(stopping=True)
            except Exception:
                pass
            self.flight = None
        if self.worker:
            try:
                self.worker.shutdown().result(timeout=5)
            except Exception:
                pass
            self.worker = None

    def wait_seconds(self):
        return 0.045 if self.flight or self.pending else 0.12

    def run(self):
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="IPHealth.Probe") as self.pool:
            while not self.closing.is_set():
                try:
                    self.start_store()
                    while not self.closing.is_set():
                        self.wake.clear()
                        self.cycle()
                        self.wake.wait(self.wait_seconds())
                except Exception as exc:
                    self.fault(exc)
                    cutoff = time.monotonic() + min(60, 5 * self.errors)
                    while time.monotonic() < cutoff and not self.closing.is_set():
                        try:
                            cmd, _ = self.inbox.get(timeout=0.25)
                        except queue.Empty:
                            continue
                        if cmd == "retry":
                            break
                        if cmd == "repair" and self.worker:
                            try:
                                self.db(repo.repair, self.storage)
                                break
                            except Exception:
                                self.emit("message", text="已确认版本也无法核实，未改写配置。")
                finally:
                    self.stop_store()
            self.emit("stopped")
