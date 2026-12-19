"""v3.1 单线程 SQLite 入口。进程内创建一次，Qt 线程只投递和接收结果。"""

from __future__ import annotations

import queue
import sqlite3
import threading
from concurrent.futures import Future
from contextlib import contextmanager
from pathlib import Path

ID = 0x49504733
DB_VERSION = 400
DAY_MS = 86_400_000


@contextmanager
def write_tx(db):
    if db.in_transaction:
        raise RuntimeError("NESTED_TRANSACTION")
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise


def connect(path, ddl):
    path = str(path)
    new = path == ":memory:" or not Path(path).exists()
    db = sqlite3.connect(path, timeout=2, isolation_level=None, check_same_thread=True)
    try:
        if new:
            db.executescript(ddl)
        if (
            db.execute("PRAGMA application_id").fetchone()[0] != ID
            or db.execute("PRAGMA user_version").fetchone()[0] != DB_VERSION
        ):
            raise ValueError("DATABASE_VERSION")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=2000")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA journal_mode=DELETE")
        return db
    except BaseException:
        db.close()
        raise


class LedgerWorker:
    """所有任务返回普通数据。提交、请求关闭都不等待磁盘或工作线程。"""

    def __init__(self, path, ddl, capacity=128):
        self.path, self.ddl = path, ddl
        self.q = queue.Queue(maxsize=capacity)
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.ready = Future()
        self.finished = Future()
        self.thread = threading.Thread(target=self._loop, name="IPHealth.Database", daemon=True)
        self.thread.start()

    def submit(self, fn, *args, **kwargs):
        result = Future()
        with self.lock:
            if self.stopping.is_set():
                raise RuntimeError("DATABASE_STOPPED")
            self.q.put_nowait((result, fn, args, kwargs))
        return result

    def shutdown(self):
        with self.lock:
            self.stopping.set()
            try:
                self.q.put_nowait(None)
            except queue.Full:
                pass
        return self.finished

    def _loop(self):
        db = None
        try:
            db = connect(self.path, self.ddl)
            self.ready.set_result(True)
            while not self.stopping.is_set() or not self.q.empty():
                try:
                    item = self.q.get()
                    if item is None:
                        break
                    future, fn, args, kw = item
                except queue.Empty:
                    continue
                if not future.set_running_or_notify_cancel():
                    continue
                try:
                    value = fn(db, *args, **kw)
                    if db.in_transaction or isinstance(value, (sqlite3.Connection, sqlite3.Cursor)):
                        raise RuntimeError("DATABASE_RESULT")
                except BaseException as exc:
                    if db.in_transaction:
                        db.rollback()
                    future.set_exception(exc)
                else:
                    future.set_result(value)
        except BaseException as exc:
            self.shutdown()
            if not self.ready.done():
                self.ready.set_exception(exc)
            while not self.q.empty():
                item = self.q.get_nowait()
                if item is None:
                    continue
                f, *_ = item
                if not f.done():
                    f.set_exception(RuntimeError("DATABASE_UNAVAILABLE"))
        finally:
            if db is not None:
                db.close()
            self.finished.set_result(True)


def install_baseline(
    db,
    *,
    previous,
    chosen,
    route_key,
    config_hash,
    approved_hash,
    port,
    now_ms,
    confirmed,
    approved_keys,
    expected_asn=None,
    country="US",
    identity=None,
    on_accept=None,
):
    """由单一写线程调用，先验证确认对象和批准集合，再整体切换、归档及审计。"""
    if confirmed is not True or chosen not in approved_keys:
        raise ValueError("APPROVAL_REQUIRED")
    with write_tx(db):
        row = db.execute("SELECT revision FROM baseline WHERE retired_ms IS NULL").fetchone()
        if previous != (row[0] if row else 0):
            raise ValueError("STALE_APPROVAL")
        if identity is not None:
            family, secret, alias = identity
            db.execute(
                """INSERT INTO ip_identity VALUES(?,?,?,?,?,?) ON CONFLICT(ip_key) DO UPDATE
                       SET last_ms=max(last_ms,excluded.last_ms)""",
                (chosen, family, secret, alias, now_ms, now_ms),
            )
        if row:
            db.execute(
                "UPDATE baseline SET retired_ms=? WHERE revision=? AND retired_ms IS NULL",
                (now_ms, previous),
            )
        db.execute(
            """INSERT INTO baseline(revision,ip_key,route_key,config_hash,approval_set_hash,
                   proxy_port,country,expected_asn,accepted_ms) VALUES(?,?,?,?,?,?,?,?,?)""",
            (previous + 1, chosen, route_key, config_hash, approved_hash, port, country, expected_asn, now_ms),
        )
        if on_accept is not None:
            on_accept(db, previous + 1)
    return previous + 1


def claim_notice(db, topic, notice_key, now_ms):
    """每个作用域、项目与到期周期最多领取一次。领取成功不代表用户已读或已复核。"""
    with write_tx(db):
        created = db.execute(
            """INSERT INTO notice_claim(notice_key,topic,claimed_ms)
            VALUES(?,?,?) ON CONFLICT(notice_key) DO NOTHING""",
            (notice_key, topic, now_ms),
        ).rowcount
    return created == 1


def due_items(items, now_ms):
    """输入按 IP 和站点隔离。上次有效人工记录为空时以首次纳入日开始计时。"""
    result = {}
    for item in items:
        days = item["days"]
        if type(days) is not int or days not in {0, 7, 14}:
            raise ValueError("REMINDER_DAYS")
        if not days:
            continue
        start = item.get("last_valid_ms")
        start = item["started_ms"] if start is None else start
        deadline = start + days * DAY_MS
        if now_ms >= deadline:
            result[item["id"]] = deadline
    return result
