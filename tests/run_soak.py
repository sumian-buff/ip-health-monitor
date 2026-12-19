"""Bounded offline runner for the shipped build. Only child belongs to the Job.
No scheduled tasks, no target websites and no live application in this job.
"""
from __future__ import annotations
from pathlib import Path
import argparse,datetime,json,os,secrets,sys,subprocess,time,traceback
import psutil,win32process,win32event,win32job
from frozen_source import verify
BASE=Path(__file__).resolve().parent
def now():return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")
def save(dest,info):
    tmp=dest.with_suffix('.new')
    with tmp.open("w",encoding="utf8") as f:
        json.dump(info,f,ensure_ascii=False,indent=1)
        f.flush();os.fsync(f.fileno())
    os.replace(tmp,dest)

def proc_info(p):
    return dict(pid=p.pid,parent=p.ppid(),exe=p.exe(),born=p.create_time())

def live(proc):
    try:return abs(psutil.Process(proc['pid']).create_time()-proc['born'])<0.05
    except psutil.NoSuchProcess:return False

def launch(args):
    if not 1<=args.seconds<=172800:raise ValueError("Duration out of bounds")
    mark=verify(args.build)
    run=secrets.token_hex(10)
    folder=args.directory.resolve()
    folder.mkdir(parents=False,exist_ok=False)
    if folder.is_symlink() or folder.resolve()!=folder:raise ValueError("Unsafe work folder")
    paths=folder/"registry.json"
    record=dict(channel=run,test="offline",boot=now(),start=time.time(),parent=proc_info(psutil.Process()),seconds=args.seconds,
           finish=time.time()+args.seconds,build=mark,temp=str(folder),descendants=[])
    save(paths,record)
    env=dict(os.environ)
    env.update(IP_HEALTH_SOAK_CHANNEL=run,TEMP=str(folder),TMP=str(folder))
    native=win32job.CreateJobObject(None,"Local\\IPHealth.Offline."+run)
    info=win32job.QueryInformationJobObject(native,win32job.JobObjectExtendedLimitInformation)
    info["BasicLimitInformation"]["LimitFlags"]|=win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    win32job.SetInformationJobObject(native,win32job.JobObjectExtendedLimitInformation,info)
    startup=win32process.STARTUPINFO()
    cmd=[sys.executable,'-I','-u','-B',str(BASE/'soak.py'),'--worker','--seconds',str(args.seconds),
          '--output',str(folder/'pulses.jsonl'),'--build',str(args.build.resolve()),'--failure',args.simulate]
    start=time.monotonic()
    summary=dict(result="FAILED",run=run,start=now(),planned=args.seconds,build=mark,mode="offline",assigned=False)
    child=thread=None
    assigned=False
    try:
        child,thread,pid,_=win32process.CreateProcess(sys.executable,subprocess.list2cmdline(cmd),None,None,False,
                           subprocess.CREATE_NO_WINDOW|0x4,env,str(folder),startup)
        try:
            win32job.AssignProcessToJobObject(native,child)
            assigned=True
            if not win32job.IsProcessInJob(child,native):raise RuntimeError("job membership not confirmed")
            record["descendants"].append(proc_info(psutil.Process(pid)))
            summary["assigned"]=True
            save(paths,record)
            win32process.ResumeThread(thread)
        except BaseException:
            if not assigned:win32process.TerminateProcess(child,3)
            raise
        finally:
            thread.Close()
        previous=set([pid])
        cancel_at=None
        while win32event.WaitForSingleObject(child,500)==win32event.WAIT_TIMEOUT:
            elapsed=time.monotonic()-start
            if elapsed<10 or int(elapsed)%60==0:
                try:
                    for p in psutil.Process(pid).children(recursive=True):
                        if p.pid in previous:continue
                        previous.add(p.pid)
                        record['descendants'].append(proc_info(p))
                        save(paths,record)
                except psutil.NoSuchProcess:pass
            if args.simulate=="controller" and elapsed>=3:os._exit(17)
            if args.simulate=="cancel" and elapsed>=2 and cancel_at is None:(folder/"cancel").touch()
            if (folder/"cancel").exists() and cancel_at is None:cancel_at=elapsed
            if elapsed>args.seconds+(2 if args.simulate=="blocked" else 20) and cancel_at is None:
                (folder/"cancel").touch()
                cancel_at=elapsed
            if cancel_at is not None and elapsed-cancel_at>(2 if args.simulate=="blocked" else 25):
                summary['forced']=True
                win32job.TerminateJobObject(native,4)
                win32event.WaitForSingleObject(child,6000)
                break
        summary['exit']=win32process.GetExitCodeProcess(child)
        log=folder/"pulses.jsonl"
        if log.exists():
            rows=[json.loads(s) for s in log.read_text("utf8").splitlines()]
            heartbeat=[x for x in rows if 'event' not in x]
            summary["heartbeats"]=len(heartbeat)
            if heartbeat:
                summary['last_heartbeat_s']=heartbeat[-1]["elapsed"]
                summary["ranges"]={k:[min(x[k] for x in heartbeat),max(x[k] for x in heartbeat)] for k in ("threads","handles","rss","queue")}
            if rows and rows[-1].get("event")=="final":
                end=rows[-1]
                summary["final"]=end
                if end["interrupted"]:summary["result"]="CANCELLED"
                elif (end["integrity"]=="ok" and end['elapsed']>=args.seconds and not summary["exit"] and
                      end['candidate']==mark and verify(args.build)==mark and end["max_gap"]<80 and
                      not end["errors"] and end["calls"]==end["attempts"] and
                      (args.seconds<86400 or (len(heartbeat)>=1440 and end["complete"]>=20 and end["successes"]>=40 and
                          set(end["colors"]).issuperset({"RED","GRAY","YELLOW","GREEN"}) and
                          any(n and n==closed for name,n,closed in end["incidents"] if name in {"GEO_SINGLE","GEO_MULTI","EXIT_CHANGED"})))):
                    summary["result"]="PASSED" if args.seconds>=86400 else "SMOKE"
    except BaseException as exc:
        summary["error"]=type(exc).__name__
        if assigned:
            (folder/"cancel").touch()
            win32event.WaitForSingleObject(child,12000)
    finally:
        for _ in range(20):
            info=win32job.QueryInformationJobObject(native,win32job.JobObjectBasicAccountingInformation)
            if not info["ActiveProcesses"]:break
            time.sleep(0.1)
        summary["job_total"]=info["TotalProcesses"]
        if info["ActiveProcesses"]:
            win32job.TerminateJobObject(native,5)
            summary["forced"]=True
        native.Close()
        if child:child.Close()
        for _ in range(20):
            if not any(live(x) for x in record["descendants"]):break
            time.sleep(.15)
        summary.update(ended=now(),remaining=sum(live(x) for x in record["descendants"]),
                       elapsed=round(time.monotonic()-start,2),temp_remaining=len(list(folder.glob("IPHealth-Offline-*"))))
        if summary["remaining"] or summary.get("forced") or summary["temp_remaining"]:summary["result"]="FAILED"
        save(folder/"summary.json",summary)
        print(summary['result'],summary["elapsed"],summary["remaining"],flush=True)
    return 0 if summary["result"] in ("PASSED","SMOKE","CANCELLED") else 2
if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--directory",type=Path,required=True)
    cli.add_argument("--build",type=Path,required=True)
    cli.add_argument("--seconds",type=int,default=86400)
    cli.add_argument("--simulate",choices=("none","error","controller","cancel","blocked"),default="none")
    raise SystemExit(launch(cli.parse_args()))
