"""Capture real CONNECT / SOCKS5 domain requests entirely on local loopback, rejecting any other destination."""
import asyncio,socket,threading
from urllib.parse import urlsplit
import pytest
import audit,sources

@pytest.mark.parametrize("scheme",["http","socks5h"])
@pytest.mark.parametrize("site",list(sources.URL))
def test_V09_loopback_transport(site,scheme,monkeypatch):
    async def go():
        loop=asyncio.get_running_loop()
        seen=[];dns=[];tcp=[];protocol_errors=[]
        async def proxy(reader,writer):
            try:
                if scheme=="http":
                    line=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),2)
                    verb,destination,version=line.split(b"\r\n")[0].split()
                    assert verb==b"CONNECT" and destination.endswith(b":443")
                    assert b"synthetic_token" not in line and b"Cookie" not in line
                    seen.append(destination.decode("ascii").split(":")[0])
                    writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                else:
                    assert await reader.readexactly(1)==b"\x05"
                    length=(await reader.readexactly(1))[0]
                    assert await reader.readexactly(length)==b"\x00"
                    writer.write(b"\x05\x00")
                    await writer.drain()
                    assert await reader.readexactly(4)==b"\x05\x01\x00\x03"
                    n=(await reader.readexactly(1))[0]
                    seen.append((await reader.readexactly(n)).decode("ascii"))
                    assert int.from_bytes(await reader.readexactly(2),"big")==443
                    writer.write(b"\x05\x05\x00\x01\x7f\x00\x00\x01\x00\x50")
                await writer.drain()
            except Exception as ex:protocol_errors.append(type(ex).__name__)
            finally:writer.close()
        server=await asyncio.start_server(proxy,"127.0.0.1",0,family=socket.AF_INET)
        port=server.sockets[0].getsockname()[1]
        original=socket.getaddrinfo
        old_connect=loop.create_connection
        def resolver(host,*a,**kw):
            dns.append(host)
            if host not in ("127.0.0.1",b"127.0.0.1"):raise AssertionError("Unexpected DNS")
            return original(host,*a,**kw)
        async def connect(factory,host=None,port=None,**kw):
            tcp.append((host,port))
            if (host,port)!=("127.0.0.1",expected_port):raise AssertionError("Unexpected remote socket")
            return await old_connect(factory,host,port,**kw)
        expected_port=port
        with monkeypatch.context() as patch:
            patch.setattr(socket,"getaddrinfo",resolver)
            patch.setattr(loop,"create_connection",connect)
            for key in ("HTTP_PROXY","HTTPS_PROXY","ALL_PROXY"):patch.setenv(key,"http://must-not-connect.invalid:8888")
            patch.setenv("NO_PROXY","*")
            req=dict(source=site,protocol=scheme)
            token="synthetic_token" if site=="IPINFO_LITE" else None
            async with server:
                first=await sources.perform(req,"2001:db8::11" if site=="SHIELD6" else "192.0.2.11",port,3,45,token,threading.Event())
                assert first["kind"]!="OK"
                assert not protocol_errors
                assert seen==[urlsplit(sources.URL[site]).hostname]
            second=await sources.perform(req,"2001:db8::11" if site=="SHIELD6" else "192.0.2.11",port,3,45,token,threading.Event())
            assert second["kind"]!="OK"
            assert not any(h not in ('127.0.0.1',b'127.0.0.1') for h in dns)
            assert tcp==[("127.0.0.1",port)]*2
            protected=set(x for hosts in audit.HOSTS.values() for x in hosts)
            assert not (protected&set(seen))
    asyncio.run(go())
