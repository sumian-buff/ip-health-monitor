"""Read the candidate's Python bridge and talk to the test-only .NET server."""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import time

import psutil
import win32pipe
import pywintypes

from frozen_source import activate


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    args = parser.parse_args()
    assert __debug__
    mark, finder = activate(args.build)
    import shield_bridge as bridge
    pipe = r"\\.\pipe\IPHealthShield41LocalChannelTest.Local.1"
    assert "shield_bridge" in finder.loaded and pipe != bridge.PIPE
    pid = os.getpid()
    start = psutil.Process(pid).create_time()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        with subprocess.Popen([str(args.fixture.resolve(strict=True)), str(pid), str(port)],
                              stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True) as server:
            try:
                assert server.stdout.readline().strip() == "READY"
                for _ in range(100):
                    try:
                        win32pipe.WaitNamedPipe(pipe, 100)
                        break
                    except pywintypes.error as exc:
                        if exc.winerror not in (2, 121, 231):
                            raise
                        time.sleep(.02)
                def peer():
                    assert server.poll() is None
                    return server.pid
                def exchange(raw):
                    return bridge.exchange(raw, name=pipe, server=peer)
                cases = ["CLOSED", "BINDING", "PROXY"] + 12 * ["OPEN"]
                for i in range(300):
                    target = cases[i % len(cases)]
                    key = ("d" if target == "BINDING" else "c") * 64
                    deadline = 0 if target == "CLOSED" else time.monotonic() + 10
                    stamp = start + int(target == "PROXY")
                    r = bridge.pulse(key, port, pid, stamp, deadline, send=exchange)
                    assert r["state"] == target and r["cli"] == ["a" * 64], (i, target, r)
                    assert (0 < r["left"] <= 4) == (target == "OPEN")
                text, _ = server.communicate("DONE\n", timeout=5)
                assert server.returncode == 0 and "verified permits 240" in text, text
                print(mark["version"], text.strip())
            finally:
                if server.poll() is None:
                    server.terminate()
                    server.wait(5)


if __name__ == "__main__":
    main()
