"""Windows IP Helper calls. All destinations are numeric input to local lookups only."""

from __future__ import annotations

import ctypes as c
import ipaddress
import socket
import threading

from contract import route_v6

api = c.WinDLL("iphlpapi", use_last_error=True)
u8, u16, u32, u64, ptr = c.c_uint8, c.c_uint16, c.c_uint32, c.c_uint64, c.c_void_p
AF6 = socket.AF_INET6


class Sock(c.Structure):
    _fields_ = [("family", u16), ("port", u16), ("ip4", u32), ("ip6", u8 * 16), ("scope", u32)]

    def addr(self):
        if self.family == AF6:
            return ipaddress.IPv6Address(bytes(self.ip6))
        if self.family == socket.AF_INET:
            return ipaddress.IPv4Address(bytes(self)[4:8])
        raise ValueError("IP_FAMILY")


class Prefix(c.Structure):
    _fields_ = [("dst", Sock), ("length", u8)]


class Row(c.Structure):
    _fields_ = [
        ("luid", u64),
        ("idx", u32),
        ("prefix", Prefix),
        ("nexthop", Sock),
        ("site", u8),
        ("valid", u32),
        ("preferred", u32),
        ("metric", u32),
        ("proto", u32),
        ("flags", u8 * 4),
        ("age", u32),
        ("origin", u32),
    ]


class Table(c.Structure):
    _fields_ = [("count", u32), ("first", Row)]


class Uni(c.Structure):
    _fields_ = [
        ("address", Sock),
        ("luid", u64),
        ("idx", u32),
        ("prefix", u32),
        ("suffix", u32),
        ("valid", u32),
        ("preferred", u32),
        ("length", u8),
        ("skip", u8),
        ("dad", u32),
        ("scope", u32),
        ("created", u64),
    ]


def table():
    buf = ptr()
    if api.GetIpForwardTable2(0, c.byref(buf)) or not buf.value:
        raise OSError("ROUTES")
    try:
        n = u32.from_address(buf.value).value
        if n > 32768:
            raise ValueError("ROUTES_SIZE")
        rows = (Row * n).from_address(buf.value + Table.first.offset)
        return sorted(
            (r.idx, str(r.prefix.dst.addr()), r.prefix.length, str(r.nexthop.addr()), r.metric)
            for r in rows
            if r.valid and r.prefix.dst.family in (socket.AF_INET, AF6)
        )
    finally:
        api.FreeMibTable(buf)


def interface(alias):
    luid = u64()
    if api.ConvertInterfaceAliasToLuid(c.c_wchar_p(alias), c.byref(luid)):
        return None
    return luid.value


def best6(dest, tun, idx=0):
    sa = Sock()
    sa.family = AF6
    sa.ip6[:] = ipaddress.IPv6Address(dest).packed
    src = Sock()
    row = Row()
    status = api.GetBestRoute2(None, idx, None, c.byref(sa), 0, c.byref(row), c.byref(src))
    if status in (1168, 1231):
        return None
    if status or src.family != AF6:
        raise OSError("BEST_ROUTE")
    uni = Uni()
    uni.address = src
    uni.luid = row.luid
    if api.GetUnicastIpAddressEntry(c.byref(uni)):
        raise OSError("SOURCE")
    return dict(
        source=str(src.addr()),
        is_tun=(row.luid == tun) if tun else None,
        index=row.idx,
        usable=bool(uni.valid and uni.preferred and not uni.skip and uni.dad == 4),
    )


def audit(routes, tun, *, names=None):
    if routes is None or not tun:
        return "UNKNOWN"
    addresses = {"2606:4700:4700::1111", "2001:4860:4860::8888"}
    checks = {(dst, 0) for dst in addresses}
    for idx, dst, length, hop, metric in routes:
        if ":" not in dst:
            continue
        if length == 0:
            checks.update((n, idx) for n in addresses)
        else:
            ip = ipaddress.IPv6Address(dst)
            if ip.is_global and not ip.is_multicast and not ip.is_reserved:
                target = str(ip if length == 128 else ip + 1)
                checks.update({(target, 0), (target, idx)})
    complete = len(checks) <= 256
    answers = []
    for dest, idx in sorted(checks, key=lambda v: (v[1], v[0]))[:256]:
        try:
            answers.append(best6(dest, tun, idx))
        except (ValueError, OSError):
            complete = False
    if names is not None:
        import socket
        for r in answers:
            if r and route_v6(True,[r])=="CANDIDATE":
                try:
                    buf=c.create_unicode_buffer(257)
                    if not api.ConvertInterfaceIndexToLuid(r["index"],c.byref(li:=u64())) and not api.ConvertInterfaceLuidToAlias(c.byref(li),buf,257):
                        names.add(buf.value[:48])
                    else:names.add(socket.if_indextoname(r["index"])[:48])
                except Exception:pass
    return route_v6(complete, answers)

def details(table,tun):
    names=set()
    state=audit(table,tun,names=names)
    return state,"、".join(sorted(names)[:3])


class Watch:
    """Keep callbacks alive until notifications have been cancelled on a different thread."""

    def __init__(self):
        self.event = threading.Event()
        self.handles = []
        self.wake=None
        def changed(*args):
            self.event.set()
            if self.wake:self.wake.set()
        self.callback = c.WINFUNCTYPE(None, ptr, ptr, u32)(changed)
        for name in ("NotifyRouteChange2", "NotifyUnicastIpAddressChange", "NotifyIpInterfaceChange"):
            h = ptr()
            if getattr(api, name)(0, self.callback, None, False, c.byref(h)) == 0:
                self.handles.append(h)

    def close(self):
        for handle in self.handles:
            api.CancelMibChangeNotify2(handle)
        self.handles = []
