"""Disposable loopback Redis and one DSWSSE document server per client."""
from contextlib import contextmanager
from pathlib import Path
import select
import shutil
import socket
import subprocess as sp
import tempfile
import time


def free_port():
    try:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            return str(listener.getsockname()[1])
    except PermissionError as exc:
        raise RuntimeError("Redis tests require permission to open local TCP sockets "
                           "on 127.0.0.1. Run in a local terminal.") from exc


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


class Redis:
    def __init__(self, port):
        self.port = port

    def command(self, *args):
        return sp.check_output(["redis-cli", "-h", "127.0.0.1", "-p", self.port, "--raw", *args],
                               timeout=5, text=True, stderr=sp.DEVNULL).strip()

    @contextmanager
    def session(self, build):
        # The server accepts one client. Read its ready line instead of probing
        # the listener, which would consume the sole connection.
        listen = free_port()
        server = sp.Popen([Path(build)/"server", listen, self.port], text=True, stdout=sp.PIPE)
        try:
            if not select.select([server.stdout], [], [], 10)[0] or (
                    server.stdout.readline().strip() != f"Ready on 127.0.0.1:{listen}"):
                raise RuntimeError("Document server failed to start")
            yield listen
            if server.wait(timeout=10) != 0:
                raise RuntimeError("Document server failed to complete the session")
        finally:
            stop(server)
            server.stdout.close()


@contextmanager
def temporary_redis():
    for tool in ("redis-server", "redis-cli"):
        if not shutil.which(tool):
            raise RuntimeError(f"Missing {tool} on PATH")
    db = Redis(free_port())
    with tempfile.TemporaryDirectory() as scratch:
        proc = sp.Popen(["redis-server", "--bind", "127.0.0.1", "--port", db.port,
                         "--save", "", "--appendonly", "no", "--dir", scratch,
                         "--loglevel", "warning"])
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("Temporary Redis failed to start")
                try:
                    info = dict(line.split(":", 1) for line in db.command("INFO", "server").splitlines()
                                if ":" in line)
                    if info.get("process_id") == str(proc.pid):
                        db.version = info["redis_version"]
                        break
                except sp.CalledProcessError:
                    pass
                time.sleep(.05)
            else:
                raise RuntimeError("Temporary Redis not ready")
            yield db
        finally:
            stop(proc)
