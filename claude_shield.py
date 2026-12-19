"""Opt-in Claude protection. The UI, service IPC and provider requests never block each other."""

from __future__ import annotations

import ipaddress
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import audit
import discovery
import localdata as ld
import shield_bridge as bridge
import sources

INTERVAL = 25
LIFETIME = 36
TIMEOUT = 6
TRANSIENT = {"CONNECT", "TIMEOUT", "DNS", "REFUSED", "PROXY_REFUSED"}
HARD = {"CHANGED", "PROXY", "BINDING", "SERVICE", "UNCOVERED", "MISSING", "CONFLICT",
        "SPLIT", "PARTIAL", "INVALID", "FOREIGN", "PAUSED", "SCOPE", "CONSENT"}
LABELS = {
    "OFF": ("未启用", "只使用普通监测。需要保护时勾选并保存。"),
    "LEGACY": ("已接入独立守护", "保留现有守护，朋友版不会再添加一套规则。"),
    "WORKING": ("正在应用保护设置", "请在 Windows 权限窗口确认。结果出来前先不要启动 Claude。"),
    "CHECK": ("正在核对保护", "等待本机保护服务和固定线路的最新结果。"),
    "LINE": ("等待线路通过", "请先查看公共出口。保持原代理开启，等待两家核验通过。"),
    "IDLE": ("保护待命", "已覆盖的程序保持拦截。打开 Claude 后会核对出口，也可提前核验。"),
    "PROBING": ("正在核对 Claude 出口", "通过已绑定的本机代理核对 ipify。完成后自动更新。"),
    "OPEN": ("保护中 · 仅限本机代理", "只允许已覆盖的程序连接绑定的本机代理端口。"),
    "RETRY": ("正在重试出口核对", "上次证据仍在有效期内。到期前没有新结果会自动暂停。"),
    "RECOVERY": ("恢复中 1/2", "第一次结果已恢复。保持原线路，第二次一致后自动继续。"),
    "CHANGED": ("Claude 出口变化", "已撤回放行请求。切回绑定的线路，等两次独立核对通过。"),
    "PROXY": ("代理进程有变化", "请恢复已确认的本机代理和端口。重启后会重新核验。"),
    "BINDING": ("保护与当前线路不符", "核实当前固定出口后，在可选功能点「修复或更新保护」。"),
    "SERVICE": ("保护服务未核实", "先不要使用 Claude。在可选功能点「修复或更新保护」，保持 Windows 防护开启。"),
    "UNCOVERED": ("发现未覆盖的程序", "暂停使用 Claude。退出更新中的或非官方版本，再打开正式安装的客户端。"),
    "MISSING": ("没有识别到 Claude", "请先安装官方 Windows 桌面端或原生 Claude Code。安装后自动复查。"),
    "CONFLICT": ("检测到另一套守护", "不要叠加两套拦截。请移除朋友版保护，保留原有独立守护。"),
    "SPLIT": ("Claude 或核验分流冲突", "规则明确指向直连、拒绝或其他线路。检查客户端规则，恢复绑定线路。"),
    "PARTIAL": ("保护安装未完成", "请先取消勾选并保存，按提示清理此版本的规则，再重新勾选。"),
    "INVALID": ("服务答复无效", "请保持原线路。若持续出现，点击「修复或更新保护」。"),
    "FOREIGN": ("同名服务无法确认", "未改动已有服务。请由本机管理员核对安装来源。"),
    "PAUSED": ("出口核验暂停", "未取得新证据，已停止申请放行。保持代理开启，按等待时间自动复查。"),
    "SCOPE": ("需要本机 HTTP 端口", "选择代理提供的 HTTP 或混合端口，重新核对线路后更新保护。"),
    "CONSENT": ("需要重新确认保护", "本机授权记录缺失或已变化。核实线路后点击「修复或更新保护」。"),
}

MESSAGES = {
    0: "Claude 保护已安装，等待服务和出口核对。请查看概览中的 Claude 保护。",
    10: "未取得当前账号的管理员权限。请使用同一 Windows 管理员账号确认。",
    11: "检测到已有的 Claude 独立守护，已保留原保护。",
    12: "已有安装或归属不符。请在原安装账号中管理保护。",
    13: "请从正式安装的 4.1 客户端中设置，先核实自己的 HTTP 代理端口。",
    14: "未找到受支持的 Claude。请先安装官方 Windows 桌面端或原生 Claude Code，再勾选。",
    15: "有 Claude 文件未通过本地签名核对。请等更新结束或检查安装来源。",
    16: "保护安装失败，本次改动已回滚。普通监测仍可用。",
    17: "保护未能完整确认，先不要使用 Claude。请重开设置，按状态修复或移除。",
    18: "另一项安装操作正在进行，请稍后重试。",
    19: "操作未完成。请查看保护状态，保留安装包并检查系统权限。",
    20: "保护组件的完整性核对未通过。请使用发行页上的完整安装包。",
    1223: "已取消 Windows 权限请求，本次未更改保护。普通监测可以继续使用。",
}


def source_for(pin):
    return "SHIELD4" if ipaddress.ip_address(pin["ip"]).version == 4 else "SHIELD6"


def eligibility(model, net, pin, invalid):
    if invalid or not pin or not model.get("pin"):
        return "LINE"
    if pin.get("protocol") != "http":
        return "SCOPE"
    x = model["x"]
    if (len(model["series"]) < 2 or any((s.get("expires") or 0) <= time.monotonic() for s in model["series"][:2])
            or model["reason"] != "OK" or model["colors"]["route"] != "GREEN"
            or not x["paired"] or x["epoch"] != "CURRENT" or x["proxy"] != "OK"
            or x["pin"] != "OK" or model["recovery"]):
        return "LINE"
    if (net.get("route") != pin["route"] or not net.get("owner_ok")
            or not net.get("listener_pid") or not net.get("listener_start")):
        return "PROXY"
    a = net.get("audit", {})
    host = urlsplit(sources.URL[source_for(pin)]).hostname
    if (host in a.get("blocked", []) or "CLAUDE_CODE" in net.get("bypass", [])
            or a.get("items", {}).get("CLAUDE_CODE", {}).get("code") in audit.HARD):
        return "SPLIT"
    return None


def probe(pin, pid, started, digest, cancel):
    """Recheck the exact listener at both ends of a single bounded, proxied request."""
    def matched():
        rows = discovery.listeners(pin["port"])
        return (len(rows) == 1 and rows[0]["pid"] == pid and rows[0]["start"] == started and
                digest("general4", f"http://127.0.0.1:{pin['port']}", rows[0]["image"]) == pin["route"])

    if cancel.is_set() or not matched():
        return dict(kind="PROXY")
    request = dict(source=source_for(pin), protocol="http")
    result = sources.run(request, pin["ip"], pin["port"], TIMEOUT, 15, None, cancel)
    if cancel.is_set() or not matched():
        return dict(kind="PROXY")
    return result


class Evidence:
    """Only samples for the current epoch may renew a lease."""

    def __init__(self):
        self.valid = self.next = self.last_ms = 0
        self.failures = 0
        self.recover = False
        self.first = False
        self.reason = "PROBING"

    def reset(self):
        self.valid = self.last_ms = 0
        if not self.failures:
            self.next = 0
        self.first = False
        self.reason = "CHANGED" if self.recover else "PROBING"

    def accept(self, result, requested, now):
        kind = result.get("kind")
        if kind == "OK" and (now < requested or now - requested > TIMEOUT + 2
                             or result.get("http_status") != 200):
            kind = "TIMEOUT"
        if kind == "OK":
            self.failures = 0
            if self.recover and not self.first:
                self.first = True
                self.reason = "RECOVERY"
                self.next = now + 10
                self.valid = 0
                return
            self.recover = self.first = False
            self.valid = requested + LIFETIME
            self.next = requested + INTERVAL
            self.reason = "OPEN"
            self.last_ms = result.get("captured", 0)
            return
        self.first = False
        self.failures += 1
        if kind == "EXIT_CHANGED":
            self.recover = True
            self.reason, self.next = "CHANGED", now + 15
        elif kind == "PROXY":
            self.reason, self.next = "PROXY", now + 5
        elif kind in TRANSIENT and self.failures == 1 and self.valid > now + 1:
            self.reason, self.next = "RETRY", now + 1
            return
        else:
            self.reason = "PAUSED"
            self.next = now + (min(180, 5 * 2 ** min(6, self.failures - 1)) if kind in TRANSIENT else 300)
        self.valid = 0

    def live(self, now):
        return self.reason in ("OPEN", "RETRY") and now < self.valid


def view(state="OFF", **values):
    title, action = LABELS[state]
    result = dict(state=state, title=title, action=action, enabled=False, registered=False,
                  count=0, desktop=0, cli=[], active=False, expires=0, probe=0, open=False, remaining=0)
    result.update(values)
    return result


class Controller:
    def __init__(self, engine, *, backend=bridge, checker=probe, pool=None):
        self.engine, self.io, self.checker = engine, backend, checker
        self.pool = pool or ThreadPoolExecutor(max_workers=3, thread_name_prefix="ClaudeShield")
        self.generation = 0
        self.current = None
        self.warm_until = self.next_message = self.recheck = 0
        self.server = self.reply = self.task = self.work = self.request = None
        self.opt = None
        self.fail_at = 0
        self.cancel = threading.Event()
        self.evidence = Evidence()
        self.last = view()
        self.flash = ""
        self.refresh()

    def refresh(self):
        self.opt = self.io.read_consent(self.engine.root)
        self.server = self.io.registration()
        self.recheck = time.monotonic() + 5

    def invalidate(self):
        self.generation += 1
        self.cancel.set()
        self.cancel = threading.Event()
        self.evidence.reset()
        self.next_message = 0
        self.reply = None

    def close(self):
        self.invalidate()
        self.pool.shutdown(wait=False, cancel_futures=True)

    def warm(self):
        self.warm_until = time.monotonic() + 55
        self.next_message = self.engine.publish_due = 0
        self.engine.wake.set()

    def submit(self, func, *args):
        job = self.pool.submit(func, *args)
        job.add_done_callback(lambda _: self.engine.wake.set())
        return job

    def _configure(self, action, port, key):
        code = self.io.run_helper(action, port, key)
        if code == 0:
            state = self.io.registration()
            if state != ("NONE" if action == "remove" else "PRESENT"):
                return 17
            prior = self.io.read_consent(self.engine.root) or {}
            self.io.consent(self.engine.root, None if action == "remove" else key, prior.get("retry", 0))
        return code

    def configure(self, args):
        action = args.get("shield_action")
        if not action:
            return
        if self.task or args.get("shield_confirm") is not True or action not in ("enable", "repair", "remove"):
            raise ValueError("CONSENT")
        self.refresh()
        e = self.engine
        if action != "remove" and (e.guard_real or not e.pin or e.pin["protocol"] != "http"):
            e.emit("shield_result", ok=False, text=MESSAGES[11 if e.guard_real else 13])
            return
        if self.server == "FOREIGN":
            e.emit("shield_result", ok=False, text=LABELS["FOREIGN"][1])
            return
        if action == "enable" and self.server != "NONE":
            e.emit("shield_result", ok=False, text=MESSAGES[12])
            return
        key = self.io.identifier(e.pin, e.storage.digest) if action != "remove" else ""
        if action == "repair" and self.server == "NONE":
            action = "enable"
        self.invalidate()
        self.task = (action, self.submit(self._configure, action, e.pin["port"] if e.pin else 0, key))
        e.publish_due = 0

    def _finish_setup(self):
        action, job = self.task
        if not job.done():
            return
        self.task = None
        try:
            rc = job.result()
        except Exception:
            rc = 17
        self.refresh()
        if rc == 0 and action != "remove":
            self.warm()
        message = MESSAGES.get(rc, MESSAGES[19])
        if rc == 0 and action == "remove":
            message = "已移除本版 Claude 保护服务和专用规则。普通监测仍可使用。"
        self.engine.emit("shield_result", ok=rc == 0, text=message)
        self.invalidate()

    def _collect(self, now):
        if self.request and self.request[-1].done():
            generation, requested, job = self.request
            self.request = None
            if generation == self.generation:
                try:
                    reply = job.result()
                    valid_to = reply.pop("expires")
                    if valid_to <= now:
                        raise ValueError("EXPIRED")
                    self.reply = dict(reply, expires=valid_to)
                    self.fail_at = 0
                except Exception:
                    if not self.fail_at:
                        self.fail_at = now
                    if not self.reply or now >= self.reply["expires"]:
                        self.reply = None
        if self.work and self.work[-1].done():
            generation, started, job = self.work
            self.work = None
            try:
                result = job.result()
            except Exception:
                result = dict(kind="CONNECT")
            if generation == self.generation and self.opt and not self.task:
                self.evidence.accept(result, started, now)
                retry = result.get("server")
                if type(retry) is int and retry > ld.now():
                    retry = min(253402300799000, retry)
                    self.io.consent(self.engine.root, self.opt["binding"], retry)
                    self.opt["retry"] = retry
                    self.evidence.valid = 0
                    self.evidence.reason = "PAUSED"
                self.next_message = 0

    def _contact(self, key, port, pid, started, deadline):
        answer = self.io.pulse(key, port, pid, started, deadline)
        now = time.monotonic()
        answer["expires"] = min(deadline, now + answer["left"]) if answer["state"] == "OPEN" else now + 3
        return answer

    def _tick(self, model, net, invalid):
        e, now = self.engine, time.monotonic()
        if self.task:
            self._finish_setup()
            if self.task:
                return view("WORKING", enabled=True, registered=self.server != "NONE")
        if now >= self.recheck:
            self.refresh()
        if self.server == "NONE" and not self.opt:
            return view("LEGACY" if e.guard_real else "OFF")
        base = dict(enabled=True, registered=self.server != "NONE")
        if e.guard_real:
            self.invalidate()
            return view("CONFLICT", **base)
        if self.server != "PRESENT":
            self.invalidate()
            return view(self.server if self.server in ("FOREIGN", "PARTIAL") else "SERVICE", **base)
        if not self.opt or not self.opt.get("binding") or not e.pin:
            self.invalidate()
            return view("CONSENT", **base)
        key = self.io.identifier(e.pin, e.storage.digest)
        if key != self.opt["binding"]:
            self.invalidate()
            return view("BINDING", **base)
        problem = eligibility(model, net, e.pin, invalid)
        pid = net.get("listener_pid") or 0
        stamp = net.get("listener_start") or 0
        context = (e.epoch, key, pid, stamp, problem)
        if context != self.current:
            self.invalidate()
            self.current = context
        self._collect(now)
        proof, answer = self.evidence, self.reply
        if answer and now >= answer["expires"]:
            answer = self.reply = None
        active = bool(answer and (answer["active"] or now < self.warm_until))
        # A valid reply is needed even for the first outbound check.
        eligible = bool(not problem and answer and answer["state"] in ("OPEN", "CLOSED"))
        wait = max(0, (self.opt["retry"] - ld.now()) / 1000)
        if not active or not eligible:
            if proof.valid or self.work and not self.cancel.is_set():
                self.cancel.set()
                self.cancel = threading.Event()
                self.generation += 1
                proof.reset()
            if not active and not proof.failures:
                proof.next = 0
        if (active and eligible and not wait and not self.work and now >= proof.next
                and now >= self.fail_at and not e.closing.is_set()):
            self.work = (self.generation, now, self.submit(self.checker, dict(e.pin), pid, stamp,
                                                         e.storage.digest, self.cancel))
        grant = eligible and active and not wait and proof.live(now)
        # A short lease must also end before either public proof goes stale.
        limit = min(proof.valid, *(s["expires"] for s in model["series"][:2])) if grant else 0
        if not self.request and now >= self.next_message:
            self.request = (self.generation, now, self.submit(self._contact, key, e.pin["port"],
                            pid, stamp, limit))
            self.next_message = now + .5
        if not answer:
            return view("SERVICE" if self.fail_at and now - self.fail_at > 3 else "CHECK", **base)
        base.update(count=answer["count"], desktop=answer["desktop"], cli=answer["cli"],
                    active=answer["active"], expires=answer["expires"], probe=proof.last_ms)
        if answer["state"] not in ("OPEN", "CLOSED"):
            return view(answer["state"], **base)
        if problem:
            return view(problem, **base)
        if wait or (proof.reason in ("PAUSED", "PROXY", "CHANGED", "RECOVERY") and not proof.live(now)):
            base["remaining"] = int(max(wait, proof.next - now, 0) + .999)
            return view("PAUSED" if wait else proof.reason, **base)
        if not active:
            return view("IDLE" if answer["state"] == "CLOSED" else "CHECK", **base)
        if not grant or answer["state"] != "OPEN":
            return view("PROBING", **base)
        base["expires"] = min(limit, base["expires"])
        return view(proof.reason, open=True, **base)

    def tick(self, model, net, invalid=False):
        try:
            result = self._tick(model, net, invalid)
        except Exception:
            self.invalidate()
            result = view("SERVICE", enabled=True, registered=self.server != "NONE")
        now = time.monotonic()
        if (result["state"] in HARD and result["state"] != self.last["state"] and
                result["state"] != self.flash):
            self.engine.emit("notice", title="Claude · " + result["title"], body=result["action"])
            self.flash = result["state"]
        if result["state"] in ("OPEN", "IDLE", "OFF"):
            self.flash = ""
        self.last = result
        return result


def report(value):
    if value["state"] in HARD:
        return "CLOSED"
    if (value["open"] or value["state"] == "IDLE") and value["expires"] > time.monotonic():
        return "REPORTED"
    return "UNKNOWN"


def present(model, value):
    extra = model["enhanced"]
    extra["shield"] = dict(value)
    if not value["enabled"]:
        return
    colors = model["colors"]
    status = report(value)
    model["x"]["guard"] = status
    colors["guard"] = {"CLOSED": "RED", "UNKNOWN": "GRAY", "REPORTED": "GREEN"}[status]
    model["guard_expires"] = value["expires"]
    model["last_probe"] = value["probe"]
    model["identity"] = "verified" if status == "REPORTED" else "unavailable"
    extra["fingerprint"] += (value["state"], value["count"], value["desktop"], len(value["cli"]))
    if colors["guard"] == "RED" or colors["guard"] == "GRAY" and colors["tray"] == "GREEN":
        if colors["route"] != "RED" and colors["tray"] not in ("RED", "YELLOW"):
            model["text"] = (value["title"], model["text"][1], value["action"])
        colors["tray"] = colors["guard"]
    elif status == "REPORTED" and colors["tray"] == "GREEN":
        model["text"] = (model["text"][0], model["text"][1], "Claude · " + value["title"])
    if value["desktop"] and model["local"].get("system") != "OK":
        extra["shield"]["hint"] = "桌面端需实际使用已绑定的本机代理。只有 TUN 时可能无法连接，请核对客户端的 HTTP 代理。"
    if value["state"] == "RETRY" and colors["tray"] == "GREEN":
        colors["tray"] = "YELLOW"
