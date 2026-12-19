"""4.1 coordination. Keeps the 3.2 writer, evidence and manual-event contracts."""
from __future__ import annotations
import copy, os, queue, secrets, sys, threading, time
from urllib.parse import urlsplit
from pathlib import Path
import integration
import claude_shield, shield_bridge
import audit, contract, discovery, enrichment as extra, guard, incidents, judgement
import ledger, limits, localcheck, localdata as ld, onboarding as setup, repository as repo, sources, surface
from engine import Engine, Host

class Windows(Host):
    general=staticmethod(discovery.general)
    candidates=staticmethod(discovery.candidates)

def _put(db,name,item):
    with ledger.write_tx(db):extra.save_extra(db,name,item)

def _end_clock(db,when,enabled6):
    if not when:return
    with ledger.write_tx(db):
        for k in ("PROXY_V6","REPUTATION"):
            s=limits.state(db,k)
            if k=="PROXY_V6" and enabled6:continue
            if (s["jump_id"]!=when or not s["clock"] or s["state"]!="CLOCK_HOLD" or
                s["failures"]>0 or s["max_delay"]>7*ledger.DAY_MS):continue
            db.execute("UPDATE source_limit SET state='RUN' WHERE bucket=?",(k,))
            db.execute("UPDATE bucket_detail SET clock_hold=0 WHERE bucket=?",(k,))
            db.execute("UPDATE source_extra SET jump_id=0 WHERE bucket=?",(k,))
            limits.record(db,ld.now(),"CIRCUIT_RESUME",k+"_CLOCK_VERIFIED")

def _fake_guard():
    # Explicitly marked 'not applicable' in every external presentation.
    return dict(cfg={},stable=True,report="NA",identity="NA",instances=None,probe=0,expires=0)

class Monitor(Engine):
    def __init__(self,root=ld.HOME,host=Windows):
        super().__init__(root,host)
        self.wizard_worker=None
        self.wizard_cancel=threading.Event()
        self.terminal_queue=queue.Queue(12)
        self.autostart_done=False
        self.user_session=secrets.token_hex(12)
        self.realtime=False
        self.ipc_state="未启动"
        self.shield=None

    def new_epoch(self):
        if getattr(self, "shield", None): self.shield.invalidate()
        if getattr(self,"proof",None) and getattr(self,"wizard_active",False):
            self.emit("wizard_error",text=setup.EXPLAIN["STALE_APPROVAL"])
        self.wizard_cancel.set()
        self.proof=None
        self.clock_round=None
        self.clock_pair_id=getattr(self,"clock_in_progress",None)
        self.recover_at=0
        self.scoped=None
        super().new_epoch()

    def start_store(self):
        self.wizard_active=False
        self.choices=[]
        self.observer=None
        self.observed=None
        self.recheck_at=0
        self.auto_detect=discovery.guarded() if self.host.names=="production" else False
        self.next_extra=0
        self.guard_real=False
        super().start_store()
        self.observe_setup=self.db(extra.read_extra,"observer")
        self.helper=self.db(extra.read_extra,"launcher")
        integration.init(self,self.helper)
        self.reputation=self.db(extra.read_extra,"reputation")
        self.custom_db=self.db(extra.read_extra,"country_file")
        self.clock_in_progress=self.db(extra.read_extra,"clock_recovery")
        self.clock_pair_id=self.clock_in_progress
        self.offline=dict(status="WAIT",text="等待出口核验")
        self.discrepancy=False
        self.zone=extra.zone_hint(self.cfg["network"]["country"])
        self.clock_bad=bool(self.clock_bad or any(self.limit[k]["clock"] for k in ("CF","IPINFO")))
        self.guard_real=bool(self.cfg["profile"]=="guarded" or self.auto_detect)
        self.read_local(full=True)
        self.refresh_enrichment()
        if self.host.names == "production" and self.root == ld.HOME and shield_bridge.installed_client():
            self.shield = claude_shield.Controller(self)
        self.realtime=True

    def stop_store(self):
        clean=self.realtime and self.closing.is_set() and self.host.names=="production"
        self.realtime=False
        if self.shield:
            self.shield.close()
            self.shield=None
        self.wizard_cancel.set()
        if self.wizard_worker:
            try:self.wizard_worker.result(timeout=12)
            except Exception:pass
            self.wizard_worker=None
        super().stop_store()
        if clean:integration.removal_receipt(self.root)

    def read_local(self,full=False):
        now=time.monotonic()
        was=self.watch.event.is_set()
        if self.host.names=="production" and not self.guard_real and (full or now>=self.next_local) and discovery.guarded():
            self.guard_real=True
            self.new_epoch()
        if self.guard_real:
            previous=self.net
            super().read_local(full)
            if self.host.names=="production" and self.net is not previous:
                discovery.guarded_details(self.net,self.cfg)
            if self.g.get("report")=="REPORTED" and self.g.get("identity")!="verified":
                self.g["report"]="UNKNOWN"
        else:
            self.g=_fake_guard()
            self.watch.event.clear()
            self.next_guard=now+5
            if full or was or now>=self.next_local or not self.net:
                if self.config_stamp()!=self.monitored_settings:
                    pin,cfg=self.db(repo.load,self.storage)
                    if pin!=self.pin or cfg!=self.cfg: raise ValueError("CONFIG_MISMATCH")
                    self.monitored_settings=self.config_stamp()
                if self.pin:
                    n=self.host.general(self.cfg["network"]["proxy_url"],self.storage.digest,prior=self.net,
                                        full=full or now>=self.next_slow,lite=self.cfg["sources"]["ipinfo_plan"]=="lite")
                else:n=dict(status="UNKNOWN",stamp=now,v6="UNKNOWN",bypass=[])
                if self.net and any(self.net.get(k)!=n.get(k) for k in ("route","topology","status","audit","bypass")):
                    self.new_epoch()
                self.net=n
                self.next_local=now+(3 if self.shield and self.shield.last["enabled"] else 10)
                if now>=self.next_slow:self.next_slow=now+60
        if was and (self.wizard_worker or self.proof):
            self.wizard_cancel.set()
            self.proof=None
        if self.net.get("audit"):
            prev=getattr(self,"audited",None)
            self.audited=self.net["audit"]
            if prev and prev!=self.audited and self.pin:self.new_epoch()

    def frame(self):
        if self.guard_real:
            f=super().frame()
            if self.pin and self.cfg["profile"]!="guarded":
                f.update(valid=False,reason="GUARD_CONFIG",pin_state="UNKNOWN",proxy="UNKNOWN")
        else:
            now=time.monotonic()
            p,v,reason=discovery.match(self.pin,self.net)
            if v=="OK" and now-self.net.get("stamp",0)>12:
                v="UNKNOWN";reason="LOCAL_INCOMPLETE"
            valid=p=="OK" and v=="OK" and now>=self.stable_at and not self.invalidate.is_set()
            if now<self.stable_at and reason=="OK":reason="STABILIZE"
            if reason=="OK" and self.clock_bad:reason="CLOCK_HOLD"
            f=dict(cfg=self.cfg,revision=self.pin_version or None,guard="NA",pin_state=p,proxy=v,epoch=self.epoch,
                    valid=valid,reason=reason,mono=now,at=ld.now(),samples=dict(self.samples),
                    bypass=self.net.get("bypass",[]),v6=self.net.get("v6","UNKNOWN"),due=self.due)
        if self.pin and any(not self.allowed_target(name) for name in sources.targets(self.cfg)[:2]):
            f.update(valid=False,proxy="CHANGED",reason="SPLIT")
        if self.clock_bad and f['reason']=='CLOCK_HOLD':
            f["clock_blocked"]=True
        return f

    def allowed_target(self,site):
        return urlsplit(sources.URL[site]).hostname not in self.net.get("audit",{}).get("blocked",[])

    def transition(self, frame):
        # Record pauses in history independently of the ordinary probe scheduler.
        if self.shield and not self.guard_real:
            state = self.shield.last
            if state["enabled"]:
                frame = dict(frame, guard=claude_shield.report(state))
            elif state["state"] == "OFF":
                frame = dict(frame, friend_off=True)
        super().transition(frame)

    def ready(self,f,trial=False):
        return (not self.closing.is_set() and not self.invalidate.is_set() and not self.wizard_active and
                not self.wizard_worker and f["valid"] and f["guard"] in ("REPORTED","NA") and
                (f["reason"]=="OK" or trial and f["reason"]=="CLOCK_HOLD"))

    def refresh_enrichment(self):
        self.next_extra=time.monotonic()+60
        if self.pin:
            self.offline=extra.offline(self.cfg,self.pin["ip"],self.custom_db)
            self.discrepancy=self.db(extra.audit_metadata,self.storage,self.pin["key"].hex(),self.offline)
            self.zone=extra.zone_hint(self.cfg["network"]["country"])

    def plan(self,manual=False,trial=None):
        if self.wizard_worker or self.wizard_active or self.flight or self.pending or not self.pin:return False
        now=time.monotonic()
        if self.recover_at and now<self.recover_at and not trial:return False
        auto_trial=False
        if not trial and not manual and self.ready(self.frame()):
            for k in ("CF","IPINFO","REPUTATION","PROXY_V6"):
                if k=="REPUTATION" and not self.cfg["extras"]["reputation"]:continue
                if k=="PROXY_V6" and not self.cfg["ipv6"]["proxy_observation"]:continue
                s=self.limit[k]
                if (s["state"]=="PAUSED" and s["retry_n"] and 0<s["retry_at"]<=ld.now()
                    and not s['clock'] and s['next']<=ld.now() and self.deadlines.get(k,0)<=now):
                    trial=k
                    auto_trial=True
                    break
        if trial=="REPUTATION" or not trial and not manual:
            if not trial and super().plan(False,None):return True
            s=self.limit["REPUTATION"]
            if (self.cfg["extras"]["reputation"] and self.allowed_target("IPQUERY") and
                self.ready(self.frame()) and self.remaining("REPUTATION")<=0 and
                (not s["blocked"] or trial=="REPUTATION") and not s['clock'] and
                judgement.view(self.frame(),self.opened)[1].route=="GREEN"):
                self.pending=[("IPQUERY",trial=="REPUTATION")]
                self.batch=secrets.token_bytes(16)
                self.batch_deadline=now+60
                self.dispatch_at=now+0.15
                return True
            return False
        result=super().plan(manual,trial)
        if result and auto_trial:
            self.pending=[v for v in self.pending if sources.BUCKET[v[0]]==trial]
        return result


    def after_check(self,sample,frame,opened):
        name=sample["source"]
        if name=="PROXY_V6":return
        t=time.monotonic()
        k=sources.BUCKET[name]
        f=dict(frame,samples=dict(self.samples))
        x,d,_=judgement.view(f,opened)
        if sample.get("trial") and sample["kind"]=="OK" and self.clock_pair_id:
            self.clock_bad=False
        healthy_clock=all(type(f["samples"].get(n,{}).get("delta")) in (int,float) and
                         abs(f["samples"][n]["delta"])<=30 for n in sources.targets(self.cfg)[:2])
        if x["paired"] and self.clock_pair_id:
            if healthy_clock and x['cf']==x['ipinfo']==self.cfg['network']['country'] and x['flags']!='UNEXPECTED' and x['asn'] not in ('REQUIRED_MISSING','CHANGED'):
                if self.clock_round and self.clock_round[0]!=sample["batch"] and sample['received']-self.clock_round[1]>=300:
                    self.db(_end_clock,self.clock_pair_id,self.cfg["ipv6"]["proxy_observation"])
                    self.db(_put,"clock_recovery",None)
                    self.clock_in_progress=self.clock_pair_id=self.clock_round=None
                elif not self.clock_round:self.clock_round=(sample["batch"],sample["received"])
            else:self.clock_round=None
        if sample["kind"]!="OK":
            self.clock_round=None
            self.recover_at=0
            if sample["kind"] in {"TIMEOUT","REFUSED","CONNECT","DNS","PROXY_REFUSED","HTTP_429"}:
                state=self.db(limits.state,k)
                when=t+max(300,((state["server"] or 0)-ld.now())/1000)
                if state["state"]!="PAUSED":self.next_auto["CF"]=self.next_auto["IPINFO"]=when
        if x["paired"]:
            if self.first_good or self.clock_round:
                self.recover_at=t+self.cfg["sources"]["confirm_recovery_min_s"]
                self.next_auto["CF"]=self.next_auto["IPINFO"]=self.recover_at
            elif self.clock_pair_id or d.route in ("YELLOW","RED"):
                self.recover_at=0
                # One timely repeat, followed by the normal interval while a fault persists.
                marker=(self.pin_version,x["cf"],x["ipinfo"],x["clock"],x["asn"],x["flags"])
                if marker!=getattr(self,"repeat_marker",None):
                    self.repeat_marker=marker
                    self.next_auto["CF"]=self.next_auto["IPINFO"]=t+300
            else:
                self.repeat_marker=None
                self.recover_at=0
        elif not self.pending and sample["kind"]=="OK":
            other="IPINFO" if k=="CF" else "CF"
            if not self.limit[other]['blocked'] and not self.limit[other].get("retry_at"):
                later=t+max(300,(self.limit[other]["next"]-ld.now())/1000)
                self.next_auto["CF"]=self.next_auto["IPINFO"]=later

    def accept_reputation(self,sample):
        if self.cfg["extras"]["reputation"]:
            self.reputation=self.db(extra.reputation_result,self.pin,sample,ld.now())
            if sample["kind"]=="OTHER_EXIT":
                self.next_auto["CF"]=self.next_auto["IPINFO"]=time.monotonic()
        self.update_limits()
        self.publish_due=0

    def propose(self):
        if self.shield and self.shield.task:
            self.emit("message",text="请等待 Claude 保护设置生效。")
            return
        if self.wizard_worker or self.pending or self.flight:
            self.emit("message",text="正在核验，完成后再打开向导。")
            return
        self.wizard_active=True
        self.proof=None
        self.choose_candidates()
        self.publish_due=0

    def choose_candidates(self):
        try:self.choices=self.host.candidates(self.guard_real)
        except Exception:self.choices=[]
        self.emit("wizard",choices=discovery.redacted(self.choices),guarded=self.guard_real,active=bool(self.pin))

    def begin_preview(self,a):
        if not self.wizard_active or self.wizard_worker or self.flight or self.pending or a.get("consent") is not True:
            raise ValueError("CONSENT")
        pos=a.get("index",-1)
        if type(pos)!=int or not 0<=pos<len(self.choices):raise ValueError("LISTENER")
        if self.clock_bad:raise ValueError("CLOCK")
        self.proof=None
        self.wizard_cancel=threading.Event()
        self.wizard_worker=self.pool.submit(setup.preview,self.choices[pos],self.cfg,self.epoch,self.storage,self.host,
                        self.db,self.wizard_cancel,confirmed=True,trial=a.get("trial") is True,deadlines=dict(self.deadlines))
        self.wizard_worker.add_done_callback(lambda _:self.wake.set())

    def preview_done(self):
        job=self.wizard_worker
        if not job or not job.done():return
        self.wizard_worker=None
        self.update_limits()
        try:
            proof=job.result()
            if self.wizard_cancel.is_set() or proof["epoch"]!=self.epoch or self.watch.event.is_set():
                raise ValueError("STALE_APPROVAL")
            if self.observer:
                self.observed=dict(address=ld.masked(proof['ip']),country=proof['country'],at=ld.now())
                return
            if not self.wizard_active:return
            self.proof=proof
            self.emit("tested",stamp=proof["stamp"],address=ld.masked(proof["ip"]),country=proof["country"],
                      asn=proof["samples"][1].get("asn"),deadline=proof["deadline"])
        except Exception as ex:
            code=ex.args[0] if isinstance(ex,ValueError) and ex.args and isinstance(ex.args[0],str) else "FORMAT"
            if self.wizard_active:
                text=setup.EXPLAIN.get(code,surface.CODES.get(code,"本次检查没有完成"))
                earliest=max(self.limit[k]["next"] for k in ("CF","IPINFO"))
                if earliest>ld.now():text+=" 最早 "+surface.short_time(earliest,True)+" 可再查。"
                self.emit("wizard_error",text=text,trial=any(self.limit[k]["state"] in ("SECURITY_HOLD","PAUSED") for k in ("CF","IPINFO")))
        finally:
            self.observer=None
            self.publish_due=0

    def helper_option(self,a):
        if "launcher" not in a:return self.helper
        if not a["launcher"]:return None
        try:
            info=integration.launcher(a["launcher"]["path"],initial=True)
            if info==a["launcher"]:return info
        except Exception:pass
        raise ValueError("LAUNCHER")

    def update_integrations(self,a,helper):
        if helper!=self.helper:
            self.db(_put,"launcher",helper)
            self.helper=helper
            self.proxy_note=""
        integration.apply(self,a)
        if self.shield: self.shield.configure(a)

    def save_proof(self,a):
        proof=self.proof
        if not self.wizard_active or self.wizard_cancel.is_set() or self.watch.event.is_set() or self.invalidate.is_set():
            raise ValueError("STALE_APPROVAL")
        helper=self.helper_option(a)
        net,g=setup.confirm(proof,self.epoch,a.get("stamp"),a.get("country"),self.host,self.storage,self.cfg)
        cfg=setup.new_config(self.cfg,proof,net,a)
        cfg['extras']['proxy_autostart']=bool(helper)
        if self.wizard_cancel.is_set() or self.watch.event.is_set() or self.invalidate.is_set():
            raise ValueError("STALE_APPROVAL")
        self.pin,self.cfg=self.db(repo.bind,self.storage,cfg,self.pin,proof["ip"],g,net,ld.now(),confirmed=True,proof=proof)
        self.pin_version=self.pin['rev']
        self.monitored_settings=self.config_stamp()
        self.guard_real=cfg['profile']=="guarded"
        self.wizard_active=False
        self.proof=self.observe_setup=self.reputation=self.observed=None
        self.last_topology=self.last_route=self.last_local_state=None
        self.guard_mismatch=False
        self.opened=self.db(incidents.active)
        self.new_epoch()
        self.g,self.net=g,net
        self.last_topology,self.last_route=net["topology"],net["route"]
        self.last_good=self.db(repo.last_good,self.pin)
        for item in proof['samples']:
            s=dict(item,epoch=self.epoch,ip_key=self.pin["key"],route_key=self.pin["route"],revision=self.pin_version,
                   outcome="OK",expires=item["received"]+cfg["sources"]["geo_ttl_min"]*60)
            s.pop("seen_ip",None)
            self.samples[s["source"]]=s
            self.last_good[s["source"]]=s["captured"]
            self.next_auto[sources.BUCKET[s["source"]]]=s["received"]+cfg["sources"]["geo_interval_min"]*60
        self.update_limits()
        self.refresh_history=True
        self.next_reminder=0
        self.sync_link()
        self.update_integrations(a,helper)
        self.refresh_enrichment()
        self.emit("wizard_saved")

    def watch_only(self):
        if self.pin or not self.observe_setup or not self.observe_setup.get("url") or self.wizard_worker or self.wizard_active or self.guard_real or self.clock_bad:return
        if time.monotonic()<max(self.stable_at,self.recheck_at):return
        self.recheck_at=time.monotonic()+60
        active=next((i for i in self.host.candidates(False) if i['url']==self.observe_setup['url'] and i['image']==self.observe_setup['image']),None)
        if not active:return
        self.observer=active
        self.wizard_cancel=threading.Event()
        self.recheck_at=time.monotonic()+2700
        self.wizard_worker=self.pool.submit(setup.preview,active,self.cfg,self.epoch,self.storage,self.host,
              self.db,self.wizard_cancel,confirmed=True,deadlines=dict(self.deadlines))
        self.wizard_worker.add_done_callback(lambda _:self.wake.set())


    def command(self,cmd,a):
        if cmd.startswith("wizard_"):
            try:
                if cmd=="wizard_reload" and self.wizard_active and not self.wizard_worker:
                    self.proof=None
                    self.choose_candidates()
                if cmd=="wizard_check":self.begin_preview(a)
                if cmd=="wizard_save":self.save_proof(a)
                if cmd=="wizard_reveal" and self.proof and a.get("stamp")==self.proof["stamp"]:
                    self.emit("wizard_ip",ip=self.proof["ip"],stamp=self.proof["stamp"])
                if cmd in ("wizard_cancel","wizard_observe"):
                    if cmd=="wizard_observe" and not self.pin:
                        option=dict(local_only=True)
                        if a.get("consent") is True and not self.guard_real and 0<=a.get('index',-1)<len(self.choices):
                            choice=self.choices[a["index"]]
                            option=dict(url=choice["url"],image=choice["image"])
                        self.db(_put,"observer",option)
                        self.observe_setup=option
                        self.observed=None
                        self.recheck_at=0
                    self.wizard_cancel.set()
                    self.wizard_active=False
                    self.proof=None
                    self.choices=[]
                    if self.pin:self.new_epoch()
                    if cmd=="wizard_observe":self.emit("wizard_saved")
            except ValueError as exc:self.emit("wizard_error",text=setup.EXPLAIN.get(str(exc),"未能确认绑定，请重试。"))
            self.publish_due=0
            return
        if cmd in ("candidate","bind"):raise ValueError("STALE_APPROVAL")
        if cmd=="confirmed_clock":
            was=self.limit["CF"]["jump_id"] or self.limit["IPINFO"]["jump_id"]
            super().command(cmd,a)
            if self.pending and was:
                self.clock_pair_id=self.clock_in_progress=was
                self.db(_put,"clock_recovery",was)
                self.clock_round=None
            return
        if cmd=="trial" and a.get("bucket") in ("CF","IPINFO"):
            if self.limit[a['bucket']]["state"]=="CLOCK_HOLD":
                self.emit("message",text="请确认电脑时间后使用「已校时，复验」。")
                return
        if cmd=="prefs" and self.wizard_active:raise ValueError("STALE_APPROVAL")
        if cmd=="shield_warm":
            if self.shield and self.shield.last["enabled"]:
                self.shield.warm()
                self.emit("message", text="已请求提前核验。请在概览查看 Claude 保护状态。")
            return
        if cmd=="extra":
            if self.shield and self.shield.task:
                self.emit("message",text="请先完成上一项保护操作。")
                return
            if not self.pin:raise ValueError("NO_BASELINE")
            if self.wizard_active or a.get("revision") not in (None,self.pin_version):raise ValueError("STALE_APPROVAL")
            cfg=copy.deepcopy(self.cfg)
            helper=self.helper_option(a)
            cfg["extras"]["proxy_autostart"]=bool(helper)
            for k in ("terminal","reputation"):
                if k in a:cfg["extras"][k]=a[k] is True
            if "db_mode" in a:
                cfg["extras"]["db_mode"]=a["db_mode"]
                if a["db_mode"]=="custom":
                    file=a.get("file") or self.custom_db
                    check=extra.offline(cfg,self.pin["ip"],file)
                    if check["status"]=="ERROR":
                        self.emit("message",text="文件无效。请选择本机的 DB-IP Lite 或 GeoLite2 国家库。")
                        return
                    self.db(_put,"country_file",file)
                    self.custom_db=file
            if not cfg['extras']['reputation']:
                if self.flight and self.flight[2]['source']=="IPQUERY":self.new_epoch()
                self.pending=[p for p in self.pending if p[0]!="IPQUERY"]
                self.db(_put,"reputation",None)
                self.reputation=None
            self.apply_settings(cfg)
            self.update_integrations(a,helper)
            self.refresh_enrichment()
            self.publish_due=0
            return
        super().command(cmd,a)

    def augment(self,model,frame):
        cfg=self.cfg
        rep=extra.reputation_info(cfg,self.pin,self.reputation,ld.now())
        pair=model["x"]["paired"]
        valid=bool(pair and self.pin and all(s['kind']=="OK" for s in model['series'][:2]))
        db=self.offline if valid else dict(status="WAIT",text="等待本轮在线地址核对")
        drift=db["status"]=="DRIFT"
        audit_data=self.net.get("audit",audit.unknown())
        if cfg["extras"]["reputation"] and not self.allowed_target("IPQUERY"):
            rep=dict(status="SPLIT",text="分流规则与核验线路冲突，已暂停 IPQuery。请先检查代理规则")
        hard=[k for k,v in audit_data["items"].items() if v["code"] in audit.HARD]
        blocked=self.net.get('bypass') or []
        colors=model["colors"]
        if not self.guard_real:
            colors["guard"]="NA"
        model["enhanced"]=dict(
            checked_at=ld.now()-int(1000*max(0,time.monotonic()-self.net.get("stamp",time.monotonic()))),
            monitor_id=self.user_session,profile=cfg["profile"],guarded=self.guard_real,verified=self.g.get("identity")=="verified",
            claude_state=self.net.get("code"),route=self.net.get("status","UNKNOWN"),online=valid,offline=db,rep=rep,remaining=self.remaining("REPUTATION"),
            zone=self.zone,iface=self.net.get('iface',''),audit=audit_data,owner=self.net.get("owner",""),
            bypass=blocked,db_drift=drift,prev_drift=self.discrepancy,observer=self.observed if not self.pin else None,
            observer_on=bool(self.observe_setup),path_owned=self.path_owned,helper_note=self.proxy_note,ipc=self.ipc_state,hard=hard,
            legacy_v6=bool(not cfg["ipv6"]["proxy_observation"] and self.limit["PROXY_V6"]["clock"] and not self.limit["PROXY_V6"]["jump_id"]),
            ipq_pause=self.limit["REPUTATION"]["state"],fingerprint=(db["status"],rep['status'],tuple(hard),bool(self.clock_round)))
        if self.pin and model["reason"] in ("LOCAL_INCOMPLETE","GUARD_CONFIG") and ld.now()-self.at_boot>60000 and colors["tray"]=="GRAY":
            model["text"]=("打开你的代理，准备好后会自动继续",*model["text"][1:])
        if self.clock_round:model["recovery"]=True
        if self.clock_pair_id and colors['route']=="GREEN":
            colors["route"]="YELLOW"
            if colors["tray"]=="GREEN":colors["tray"]="YELLOW"
        if not self.pin:
            label="仅观察 · 未绑定固定出口" if self.observe_setup else "还没有确认线路"
            if self.observed and self.observe_setup:
                label="仅观察 · "+self.observed["address"]+" · "+surface.place(self.observed["country"])
            model["text"]=(label,"未绑定时不能受管启动","选择「设置线路」以完成绑定")
        if self.wizard_active and self.pin:
            if colors["tray"]!="RED":colors["tray"]="GRAY"
            model["text"]=("正在重新确认线路","保存前不会更改原绑定","终端启动暂时不可用")
        if hard and colors["tray"]!="RED":
            colors["tray"]="RED"
            model["text"]=(incidents.names(cfg).get(hard[0],hard[0])+" 分流异常，请先暂停该目标",*model['text'][1:])
        if frame["reason"]=="SPLIT":
            model["text"]=("规则显示查询将走其他线路，已暂停核验",*model["text"][1:])
        if drift and colors["tray"]=="GREEN":
            colors["tray"]="YELLOW"
            model["text"]=("本地库与在线地区有分歧",*model["text"][1:])
        if model["recovery"] and self.recover_at and colors["tray"]!="RED":
            model["text"]=("恢复中 1/2 · 最早 "+surface.short_time(ld.now()+1000*max(self.remaining(k) for k in ("CF","IPINFO")))+" 自动复查",*model["text"][1:])
        if rep.get('flagged') or rep['status'] in ("OTHER_EXIT","SPLIT") or self.zone.startswith("与目标常用") or self.discrepancy:
            if colors["environment"]=="GREEN":colors["environment"]="YELLOW"

        if self.shield:
            invalid = (not self.realtime or self.closing.is_set() or self.wizard_active or
                       self.watch.event.is_set() or self.invalidate.is_set() or self.clock_bad)
            current = self.shield.tick(model, self.net, invalid=invalid)
            claude_shield.present(model, current)

    def cycle(self):
        self.preview_done()
        super().cycle()
        if self.proof and time.monotonic()>=self.proof['deadline']:
            self.proof=None
            self.emit("wizard_error",text=setup.EXPLAIN["STALE_APPROVAL"])
        if time.monotonic()>=self.next_extra:self.refresh_enrichment()
        self.watch_only()
        self.reply_gate()

    def reply_gate(self):
        if self.terminal_queue.empty():return
        import gate
        for _ in range(4):
            try:deadline,request,reply=self.terminal_queue.get_nowait()
            except queue.Empty:break
            if deadline<=time.monotonic() or self.closing.is_set():
                reply.put(None)
                continue
            try:
                if self.shield and request['target']=="claude" and self.shield.last["enabled"]:
                    self.shield.warm()
                self.read_local(full=True)
                frame=self.frame()
                self.transition(frame)
                self.publish(frame)
                m=self.latest
                if request['target']=='claude' and self.host.names=="production" and not self.guard_real:
                    try:
                        state,parts,bypass=localcheck.claude_config(self.cfg["network"]["proxy_url"])
                        status="INVALID" if bypass or state=="UNKNOWN" and any(parts) else state
                    except Exception:status="INVALID"
                    m=dict(m,enhanced=dict(m["enhanced"],claude_state=status))
                out=gate.summarize(m,request["target"],request["allow"])
                if self.wizard_active or self.invalidate.is_set() or self.watch.event.is_set() or not self.realtime or self.cancel.is_set():
                    out.update(code=2,wait=True,soft=False,reasons=["网络或配置正在变更"])
                if time.monotonic()-m["timestamp"]>3 or time.monotonic()>=deadline:
                    out=None
                reply.put(out)
            except Exception:
                reply.put(None)
                raise

    def wait_seconds(self):
        if not self.inbox.empty() or not self.terminal_queue.empty() or self.closing.is_set():return 0
        now=time.monotonic()
        times=[self.next_guard,self.next_local,self.next_limits,self.publish_due,self.next_extra,self.next_reminder]
        if self.pending and not self.flight:times.append(self.dispatch_at)
        if self.flight and self.flight[0].done():return 0
        if self.stable_at>now:times.append(self.stable_at)
        if self.recover_at>now:times.append(self.recover_at)
        if self.g.get("expires",0)>now:times.append(self.g["expires"])
        times.extend(s["expires"] for s in self.samples.values() if s.get("expires",0)>now)
        return max(0.002,min(1,min(times)-now))
