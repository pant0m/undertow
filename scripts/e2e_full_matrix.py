#!/usr/bin/env python3
"""End-to-end real-process server (`undertow-server`) + client (`undertow-node`) verification matrix.

Launches standalone OS processes and exercises every transport wire mode (`raw`, `raw+TLS`, `ws`, `ws+TLS`,
`http`, `http+TLS`, `quic`), mixed-hop QUIC/WSS/RAW zero-trust chains (`--server-pubkey`, `--ws-path`,
`--file-root`, `--audit-log`), upstream proxies (`--socks5-proxy` with auth and `--http-proxy` HTTP CONNECT),
active/passive server & node roles, port reuse (`--rehost`/`--report` SO_REUSEPORT + transparent HTTP
backend fallback), GBK interactive shell transcoding (`-cs gbk`), deep 5-tier dual-branch heterogeneous
topologies, mid-tier fault isolation & cascade auto-recovery, 16-stream concurrent reverse `backward`
traffic, and multi-MiB / zero-byte / Unicode-quoted file upload & download (SHA-256 verified).

Usage:
  python3 scripts/e2e_full_matrix.py [--skip-build]
"""

import argparse
import hashlib
import os
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

WS_ROOT = Path(__file__).resolve().parent.parent
HOME = Path.home()
CARGO = str(HOME / ".cargo/bin/cargo") if (HOME / ".cargo/bin/cargo").exists() else "cargo"

PROMPT_EXIT = "[*] Do you really want to exit undertow?(y/n): "
PROMPT_STOP_SOCKS = "[*] Do you really want to shutdown socks?(y/n): "
PROMPT_STOP_FORWARD = "[*] Do you really want to shutdown forward?(y/n): "
PROMPT_STOP_BACKWARD = "[*] Do you really want to shutdown backward?(y/n): "
PROMPT_LISTEN_MODE = "[*] Please choose the mode(1.Normal passive/2.IPTables Reuse/3.SOReuse): "
PROMPT_LISTEN_ADDR = "[*] Please input the [ip:]<port> : "
PROMPT_STOP_CHOICE = "[*] Please choose one to close: "


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def wait_sha256(path: Path, expected: str, timeout_s: float = 35.0) -> None:
    deadline = time.time() + timeout_s
    last = "file missing"
    while time.time() < deadline:
        if path.exists() and path.is_file():
            try:
                last = sha256_file(path)
            except OSError:
                last = "io error"
            if last == expected:
                return
        time.sleep(0.1)
    raise AssertionError(f"SHA-256 mismatch for {path}: expected {expected}, last={last}")


def rss_mb(pid: int) -> float:
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return int(out) / 1024.0
    except Exception:
        return 0.0


def find_local_reuse_ip() -> str | None:
    try:
        out = subprocess.check_output(["ifconfig"], text=True, timeout=5)
    except Exception:
        return None
    for line in out.splitlines():
        t = line.strip()
        if not t.startswith("inet "):
            continue
        ip = t.split()[1]
        if ip.startswith("127.") or not ip:
            continue
        backend = None
        reuse = None
        client = None
        accepted = None
        try:
            backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            backend.bind(("127.0.0.1", 0))
            backend.listen(16)
            port = backend.getsockname()[1]

            reuse = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            reuse.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                reuse.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            reuse.bind((ip, port))
            reuse.listen(16)
            reuse.settimeout(1.5)

            client = socket.create_connection((ip, port), timeout=1.5)
            accepted, _ = reuse.accept()
            return ip
        except OSError:
            continue
        finally:
            for s in (accepted, client, reuse, backend):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
    return None


def _bridge_sockets(a: socket.socket, b: socket.socket, counter: list[int], lock: threading.Lock) -> None:
    def pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                buf = src.recv(65536)
                if not buf:
                    break
                with lock:
                    counter[0] += len(buf)
                dst.sendall(buf)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=pump, args=(a, b), daemon=True)
    t2 = threading.Thread(target=pump, args=(b, a), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    for s in (a, b):
        try:
            s.close()
        except OSError:
            pass


class ToggleTcpRelay:
    """Real TCP port forwarder that can sever and block/unblock links to test auto-reconnect."""

    def __init__(self, target: tuple[str, int]) -> None:
        self.target = target
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.addr = self.sock.getsockname()
        self._conns: list[socket.socket] = []
        self._lock = threading.Lock()
        self.accept_enabled = True
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self) -> None:
        while not self.stop_flag.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            if not self.accept_enabled:
                try:
                    c.close()
                except OSError:
                    pass
                continue
            try:
                up = socket.create_connection(self.target, timeout=10)
            except OSError:
                c.close()
                continue
            c.settimeout(None)
            up.settimeout(None)
            with self._lock:
                self._conns.extend([c, up])
            threading.Thread(
                target=_bridge_sockets, args=(c, up, [0], threading.Lock()), daemon=True
            ).start()

    def set_enabled(self, enabled: bool) -> None:
        self.accept_enabled = enabled
        if not enabled:
            self.sever_all()

    def sever_all(self) -> None:
        with self._lock:
            conns = list(self._conns)
            self._conns.clear()
        for s in conns:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_flag.set()
        self.sever_all()
        try:
            self.sock.close()
        except OSError:
            pass


class TcpEchoServer:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.addr = self.sock.getsockname()
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self) -> None:
        while not self.stop_flag.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    @staticmethod
    def _serve(conn: socket.socket) -> None:
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_flag.set()
        self.sock.close()


class UdpEchoServer:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = self.sock.getsockname()
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self.stop_flag.is_set():
            try:
                data, addr = self.sock.recvfrom(65536)
                if data:
                    self.sock.sendto(data, addr)
            except OSError:
                return

    def close(self) -> None:
        self.stop_flag.set()
        self.sock.close()


class HttpBackendServer:
    """Simple HTTP backend bound on 127.0.0.1:<port> for testing --rehost/--report transparent fallback."""

    def __init__(self, marker: str = "BACKEND_FALLBACK_HTTP_200_OK") -> None:
        self.marker = marker
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.hits = 0
        self._lock = threading.Lock()
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self.stop_flag.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5)
            req = conn.recv(4096)
            if req:
                with self._lock:
                    self.hits += 1
                body = self.marker.encode("utf-8")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
                conn.sendall(resp)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_flag.set()
        self.sock.close()


class MiniSocks5AuthProxy:
    """Real RFC 1928 SOCKS5 upstream proxy requiring username/password auth and counting relayed bytes."""

    def __init__(self, username: str, password: str) -> None:
        self.username = username.encode()
        self.password = password.encode()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.addr = self.sock.getsockname()
        self.bytes_relayed = [0]
        self._lock = threading.Lock()
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self) -> None:
        while not self.stop_flag.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        out = b""
        while len(out) < n:
            chunk = conn.recv(n - len(out))
            if not chunk:
                raise OSError("unexpected EOF")
            out += chunk
        return out

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(15)
            ver, nmethods = self._recv_exact(conn, 2)
            methods = self._recv_exact(conn, nmethods)
            if ver != 5 or 2 not in methods:
                conn.sendall(b"\x05\xff")
                conn.close()
                return
            conn.sendall(b"\x05\x02")
            aver, ulen = self._recv_exact(conn, 2)
            user = self._recv_exact(conn, ulen)
            plen = self._recv_exact(conn, 1)[0]
            pw = self._recv_exact(conn, plen)
            if aver != 1 or user != self.username or pw != self.password:
                conn.sendall(b"\x01\x01")
                conn.close()
                return
            conn.sendall(b"\x01\x00")
            head = self._recv_exact(conn, 4)
            assert head[0] == 5 and head[1] == 1
            atyp = head[3]
            if atyp == 1:
                host = socket.inet_ntoa(self._recv_exact(conn, 4))
            elif atyp == 3:
                dlen = self._recv_exact(conn, 1)[0]
                host = self._recv_exact(conn, dlen).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(conn, 16))
            else:
                conn.close()
                return
            port = struct.unpack("!H", self._recv_exact(conn, 2))[0]
            up = socket.create_connection((host, port), timeout=15)
            conn.settimeout(None)
            up.settimeout(None)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\00")
            _bridge_sockets(conn, up, self.bytes_relayed, self._lock)
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_flag.set()
        self.sock.close()


class MiniHttpConnectProxy:
    """Real HTTP CONNECT upstream proxy server counting relayed bytes."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.addr = self.sock.getsockname()
        self.bytes_relayed = [0]
        self._lock = threading.Lock()
        self.stop_flag = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self) -> None:
        while not self.stop_flag.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(15)
            req = b""
            while b"\r\n\r\n" not in req and len(req) < 16384:
                chunk = conn.recv(1)
                if not chunk:
                    conn.close()
                    return
                req += chunk
            first = req.decode("latin1").splitlines()[0]
            parts = first.split()
            assert parts[0].upper() == "CONNECT"
            host, port_s = parts[1].rsplit(":", 1)
            up = socket.create_connection((host, int(port_s)), timeout=15)
            conn.settimeout(None)
            up.settimeout(None)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            _bridge_sockets(conn, up, self.bytes_relayed, self._lock)
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_flag.set()
        self.sock.close()


def socks5_tcp_connect(
    proxy_addr: tuple[str, int],
    target_host: str,
    target_port: int,
    user: str = "",
    password: str = "",
) -> socket.socket:
    s = socket.create_connection(proxy_addr, timeout=15)
    s.settimeout(15)
    if user or password:
        s.sendall(bytes([5, 2, 0, 2]))
        ver, method = s.recv(2)
        assert ver == 5 and method == 2, f"SOCKS5 method negotiation failed: {ver},{method}"
        ub, pb = user.encode(), password.encode()
        s.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
        av, ar = s.recv(2)
        assert av == 1 and ar == 0, f"SOCKS5 user/pass auth failed: {av},{ar}"
    else:
        s.sendall(bytes([5, 1, 0]))
        ver, method = s.recv(2)
        assert ver == 5 and method == 0, f"SOCKS5 no-auth negotiation failed: {ver},{method}"

    hb = target_host.encode()
    s.sendall(bytes([5, 1, 0, 3, len(hb)]) + hb + struct.pack("!H", target_port))
    hdr = s.recv(4)
    assert len(hdr) == 4 and hdr[1] == 0, f"SOCKS5 CONNECT failed: {hdr.hex()}"
    atyp = hdr[3]
    if atyp == 1:
        s.recv(4)
    elif atyp == 3:
        ln = s.recv(1)[0]
        s.recv(ln)
    elif atyp == 4:
        s.recv(16)
    s.recv(2)
    return s


def socks5_udp_associate(
    proxy_addr: tuple[str, int], user: str = "", password: str = ""
) -> tuple[socket.socket, tuple[str, int]]:
    s = socket.create_connection(proxy_addr, timeout=15)
    s.settimeout(15)
    if user or password:
        s.sendall(bytes([5, 2, 0, 2]))
        assert s.recv(2) == bytes([5, 2])
        ub, pb = user.encode(), password.encode()
        s.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
        assert s.recv(2) == bytes([1, 0])
    else:
        s.sendall(bytes([5, 1, 0]))
        assert s.recv(2) == bytes([5, 0])
    s.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
    rep = s.recv(10)
    assert len(rep) >= 10 and rep[1] == 0, f"UDP ASSOCIATE failed: {rep.hex()}"
    bnd_port = struct.unpack("!H", rep[8:10])[0]
    bnd_ip = socket.inet_ntoa(rep[4:8]) if rep[3] == 1 else "127.0.0.1"
    if bnd_ip == "0.0.0.0":
        bnd_ip = "127.0.0.1"
    return s, (bnd_ip, bnd_port)


def udp_encap(target: tuple[str, int], payload: bytes) -> bytes:
    ip = socket.inet_aton(target[0])
    return bytes([0, 0, 0, 1]) + ip + struct.pack("!H", target[1]) + payload


def udp_decap(pkt: bytes) -> bytes:
    assert pkt[:3] == b"\x00\x00\x00", f"bad RSV/FRAG in {pkt[:8].hex()}"
    atyp = pkt[3]
    if atyp == 1:
        off = 4 + 4 + 2
    elif atyp == 3:
        off = 4 + 1 + pkt[4] + 2
    elif atyp == 4:
        off = 4 + 16 + 2
    else:
        raise AssertionError(f"bad ATYP {atyp}")
    return pkt[off:]


def verify_tcp_echo(addr: tuple[str, int], size: int = 128 * 1024) -> None:
    c = socket.create_connection(addr, timeout=15)
    c.settimeout(15)
    payload = os.urandom(size)
    c.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = c.recv(65536)
        assert chunk, "EOF during TCP echo verification"
        got += chunk
    assert got == payload
    c.close()


class PipeConsole:
    """Drives an `undertow-server` binary in piped-stdin batch mode using byte-stream expect."""

    def __init__(self, args: list[str], tag: str) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix=f"ut_e2e_{tag}_"))
        self.err_path = self.dir / "stderr.log"
        self.err_file = open(self.err_path, "wb")
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.err_file,
            cwd=str(self.dir),
        )
        self.all_bytes = b""
        self.char_cursor = 0

    def send(self, line: str) -> None:
        assert self.proc.poll() is None, f"process already exited ({self.proc.returncode}) before {line!r}"
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def expect(self, needle: str, timeout_s: float = 20.0) -> str:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            text = self.all_bytes.decode("utf-8", errors="replace")
            idx = text.find(needle, self.char_cursor)
            if idx >= 0:
                self.char_cursor = idx + len(needle)
                return text[:self.char_cursor]
            r, _, _ = select.select([self.proc.stdout.fileno()], [], [], 0.05)
            if r:
                chunk = os.read(self.proc.stdout.fileno(), 65536)
                if chunk:
                    self.all_bytes += chunk
                else:
                    break
        tail = self.all_bytes.decode("utf-8", errors="replace")[-2500:]
        err_tail = self.err_path.read_text(errors="replace")[-1500:] if self.err_path.exists() else ""
        raise AssertionError(
            f"expect {needle!r} timed out (rc={self.proc.poll()})\n--- stdout tail ---\n{tail}\n--- stderr tail ---\n{err_tail}"
        )

    def run_expect(self, cmd: str, needle: str, timeout_s: float = 20.0) -> str:
        self.send(cmd)
        return self.expect(needle, timeout_s)

    def wait_exit(self, timeout_s: float = 15.0) -> int:
        try:
            rc = self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired as exc:
            raise AssertionError(
                f"process did not exit within {timeout_s}s\n{self.all_bytes.decode(errors='replace')[-1500:]}"
            ) from exc
        return rc

    def kill(self) -> None:
        try:
            self.proc.kill()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=3)
        except Exception:
            pass
        try:
            self.err_file.close()
        except Exception:
            pass
        shutil.rmtree(self.dir, ignore_errors=True)


def pass_step(msg: str) -> None:
    print(f"  [PASS] {msg}", flush=True)


def verify_file_roundtrip(
    srv: PipeConsole, work: Path, label: str, size_bytes: int, timeout_s: float = 90.0
) -> str:
    src = work / f"{label}_src.bin"
    data = os.urandom(size_bytes)
    src.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    remote = work / f"{label}_remote.bin"
    dl = work / f"{label}_dl.bin"
    srv.run_expect(f'upload "{src}" "{remote}"', "Upload completed", timeout_s)
    wait_sha256(remote, sha, 30)
    srv.run_expect(f'download "{remote}" "{dl}"', "Download completed", timeout_s)
    wait_sha256(dl, sha, 30)
    return sha


def scenario_multihop_raw(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Scenario 1] 3-Hop Server + Nodes (`raw`), all REPL tunnels, root reconnect & file transfers",
        flush=True,
    )
    tcp_echo = TcpEchoServer()
    udp_echo = UdpEchoServer()
    work = Path(tempfile.mkdtemp(prefix="ut_e2e_s1_files_"))
    procs: list[subprocess.Popen] = []
    srv: PipeConsole | None = None
    root_relay: ToggleTcpRelay | None = None
    try:
        cport = free_port()
        srv = PipeConsole(
            [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{cport}",
                "-s",
                "s1-secret",
                "-down",
                "raw",
                "--heartbeat",
            ],
            "s1_srv",
        )
        srv.expect("undertow-server listening on", 10)
        root_relay = ToggleTcpRelay(("127.0.0.1", cport))

        n0 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"{root_relay.addr[0]}:{root_relay.addr[1]}",
                "-s",
                "s1-secret",
                "-up",
                "raw",
                "-down",
                "raw",
                "--reconnect",
                "1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n0)

        srv.expect("Connected to root node; entering console.", 20)
        srv.run_expect("detail", "Connected nodes: 1", 15)
        srv.run_expect("topo", "controller", 10)
        pass_step("handshake + detail/topo online (HI/UUID/MYINFO)")

        n1_port = free_port()
        n1 = subprocess.Popen(
            [
                str(node_bin),
                "-l",
                f"127.0.0.1:{n1_port}",
                "-s",
                "s1-secret",
                "-up",
                "raw",
                "-down",
                "raw",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(n1)
        assert "node listening on" in n1.stdout.readline()

        srv.run_expect("use 0", "Now using node 0", 10)
        srv.run_expect("status", "Socks status:", 10)
        srv.run_expect("addmemo s1_memo_ok", "Memo added!", 10)
        srv.run_expect("detail", "s1_memo_ok", 10)
        srv.run_expect("delmemo", "Memo deleted!", 10)
        pass_step("node panel status / addmemo / delmemo")

        srv.run_expect(f"connect 127.0.0.1:{n1_port}", "Connect command succeeded", 15)
        srv.run_expect("detail", "Connected nodes: 2", 15)
        pass_step("hop 1 attached via `connect`")

        srv.run_expect("use 1", "Now using node 1", 10)
        srv.send("listen")
        srv.expect(PROMPT_LISTEN_MODE, 10)
        srv.send("bad")
        srv.expect("Please input 1/2/3!", 10)
        n1_listen_port = free_port()
        srv.send("listen")
        srv.expect(PROMPT_LISTEN_MODE, 10)
        srv.send("1")
        srv.expect(PROMPT_LISTEN_ADDR, 10)
        srv.send(f"127.0.0.1:{n1_listen_port}")
        srv.expect("Node is listening on", 15)

        n2 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{n1_listen_port}",
                "-s",
                "s1-secret",
                "-up",
                "raw",
                "-down",
                "raw",
                "--reconnect",
                "1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n2)
        srv.expect("Node id is 2", 15)
        srv.run_expect("detail", "Connected nodes: 3", 15)
        pass_step("hop 2 attached via interactive `listen` -> 3-hop chain ready")

        srv.run_expect("use 2", "Now using node 2", 10)
        srv.send("shell")
        srv.expect("Waiting for response", 15)
        srv.send("echo PROC_SHELL_$((777+123))")
        srv.expect("PROC_SHELL_900", 20)
        srv.send("echo PROC_STDERR_$((20+3)) 1>&2")
        srv.expect("PROC_STDERR_23", 20)
        srv.send("exit")
        srv.run_expect("addmemo back_from_shell", "Memo added!", 15)
        pass_step("shell session over 3 hops (stdout + stderr merged + exit)")

        socks_port = free_port()
        srv.run_expect(
            f"socks 127.0.0.1:{socks_port} socksuser sockspass",
            "Socks start successfully!",
            20,
        )
        c = socks5_tcp_connect(
            ("127.0.0.1", socks_port), "127.0.0.1", tcp_echo.addr[1], "socksuser", "sockspass"
        )
        payload = os.urandom(128 * 1024)
        c.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = c.recv(65536)
            assert chunk
            got += chunk
        assert got == payload
        c.close()

        udp_ctrl, urelay = socks5_udp_associate(("127.0.0.1", socks_port), "socksuser", "sockspass")
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(10)
        for i in range(3):
            body = f"udp-proc-datagram-{i}".encode()
            u.sendto(udp_encap(udp_echo.addr, body), urelay)
            pkt, _ = u.recvfrom(65536)
            assert udp_decap(pkt) == body
        u.close()
        udp_ctrl.close()

        srv.send("stopsocks")
        srv.expect(PROMPT_STOP_SOCKS, 10)
        srv.send("maybe")
        srv.expect("Please input y/n!", 10)
        srv.send("stopsocks")
        srv.expect(PROMPT_STOP_SOCKS, 10)
        srv.send("n")
        srv.run_expect("tunnels", "socks=1", 10)
        srv.send("stopsocks")
        srv.expect(PROMPT_STOP_SOCKS, 10)
        srv.send("y")
        srv.expect("Socks service has been closed successfully!", 15)
        pass_step("3-hop SOCKS5 user/pass TCP + UDP ASSOCIATE & interactive stopsocks")

        fwd_port = free_port()
        srv.run_expect(
            f"forward 127.0.0.1:{fwd_port} 127.0.0.1:{tcp_echo.addr[1]}",
            "Forward start successfully!",
            20,
        )
        verify_tcp_echo(("127.0.0.1", fwd_port), 256 * 1024)
        srv.send("stopforward")
        srv.expect(PROMPT_STOP_FORWARD, 10)
        srv.send("y")
        srv.expect(PROMPT_STOP_CHOICE, 10)
        srv.send("0")
        srv.expect("Forward service has been closed successfully!", 15)
        pass_step("3-hop forward 256KiB random echo & interactive stopforward")

        rport = free_port()
        srv.run_expect(
            f"backward {rport} {tcp_echo.addr[1]}",
            "Backward start successfully!",
            20,
        )
        verify_tcp_echo(("127.0.0.1", rport), 64 * 1024)
        srv.send("stopbackward")
        srv.expect(PROMPT_STOP_BACKWARD, 10)
        srv.send("y")
        srv.expect(PROMPT_STOP_CHOICE, 10)
        srv.send("0")
        srv.expect("Backward service has been closed successfully!", 15)
        pass_step("3-hop backward 64KiB echo & interactive stopbackward")

        big_sha = verify_file_roundtrip(srv, work, "big16m", 16 * 1024 * 1024 + 12345, 90)
        pass_step(f"3-hop 16 MiB file upload + download SHA-256 verified ({big_sha[:16]}...)")

        zero_src = work / "zero.bin"
        zero_src.write_bytes(b"")
        zero_remote = work / "zero_remote.bin"
        zero_dl = work / "zero_dl.bin"
        srv.run_expect(f"upload {zero_src} {zero_remote}", "Upload completed", 20)
        srv.run_expect(f"download {zero_remote} {zero_dl}", "Download completed", 20)
        assert zero_dl.exists() and zero_dl.stat().st_size == 0

        uni_src = work / "测试 文件 源.bin"
        uni_data = os.urandom(512 * 1024 + 777)
        uni_src.write_bytes(uni_data)
        uni_sha = hashlib.sha256(uni_data).hexdigest()
        uni_remote = work / "远端 传输 副本.bin"
        uni_dl = work / "下载 验证 副本.bin"
        srv.run_expect(f'upload "{uni_src}" "{uni_remote}"', "Upload completed", 30)
        wait_sha256(uni_remote, uni_sha, 20)
        srv.run_expect(f'download "{uni_remote}" "{uni_dl}"', "Download completed", 30)
        wait_sha256(uni_dl, uni_sha, 20)

        srv.run_expect(
            f'upload "{uni_src}" "/nonexistent_ut_e2e_dir_999/bad.bin"',
            "Upload failed",
            20,
        )
        srv.run_expect(
            f'download "/nonexistent_ut_e2e_file_999.bin" "{work / "never.bin"}"',
            "Download failed",
            20,
        )
        verify_file_roundtrip(srv, work, "recovery_after_err", 256 * 1024 + 19, 30)
        pass_step("0-byte file, quoted Unicode/space paths, error rejection & recovery transfer")

        root_relay.sever_all()
        srv.expect("Root node offline", 15)
        srv.expect("reconnect=true", 20)
        srv.expect("Node 2 is reonline!", 20)
        srv.run_expect("detail", "Connected nodes: 3", 15)
        srv.run_expect("use 2", "Now using node 2", 10)
        verify_file_roundtrip(srv, work, "post_reconnect_3hop", 1024 * 1024 + 515, 45)
        pass_step("root link severed -> 3-hop subtree auto-reconnected & 1MiB file transfer verified")

        srv.run_expect("use 2", "Now using node 2", 10)
        srv.run_expect("shutdown", "Shutdown command sent", 10)
        rc = n2.wait(timeout=15)
        assert rc == 0, f"node 2 exited with non-zero after shutdown: {rc}"
        srv.expect("Node offline: id=2", 15)
        srv.run_expect("detail", "Connected nodes: 2", 15)
        pass_step("shutdown leaf node 2 -> process exited code 0 & NODEOFFLINE updated topology")

        srv.send("back")
        srv.expect("Returned to main panel", 10)
        srv.send("exit")
        srv.expect(PROMPT_EXIT, 10)
        srv.send("n")
        srv.run_expect("use 0", "Now using node 0", 10)
        srv.send("exit")
        srv.expect(PROMPT_EXIT, 10)
        srv.send("y")
        srv.expect("BYE!", 10)
        assert srv.wait_exit(15) == 0
        pass_step("interactive exit (n cancels, y exits) -> undertow-server exit code 0")
    finally:
        if root_relay is not None:
            root_relay.close()
        if srv is not None:
            srv.kill()
        for p in procs:
            if p.poll() is None:
                p.kill()
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass
        tcp_echo.close()
        udp_echo.close()
        shutil.rmtree(work, ignore_errors=True)


def scenario_all_wire_and_tls_modes(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Scenario 2] All remaining wire & TLS modes (`raw+TLS`, `ws`, `ws+TLS`, `http`, `http+TLS`, `quic`) + file transfer",
        flush=True,
    )
    tcp_echo = TcpEchoServer()
    work = Path(tempfile.mkdtemp(prefix="ut_e2e_s2_modes_"))
    modes = [
        ("raw", True),
        ("ws", False),
        ("ws", True),
        ("http", False),
        ("http", True),
        ("quic", False),
    ]
    try:
        for wire, tls in modes:
            label = f"{wire}_{'tls' if tls else 'plain'}"
            secret = f"s2-{label}-secret"
            cport = free_udp_port() if wire == "quic" else free_port()
            srv_args = [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{cport}",
                "-s",
                secret,
                "--down",
                wire,
            ]
            node_args = [
                str(node_bin),
                "-c",
                f"127.0.0.1:{cport}",
                "-s",
                secret,
                "-up",
                wire,
                "-down",
                wire,
            ]
            if tls:
                srv_args += ["--tls-enable", "--domain", "localhost"]
                node_args += ["--tls-enable", "--domain", "localhost"]
            elif wire == "quic":
                srv_args += ["--domain", "localhost"]
                node_args += ["--domain", "localhost"]

            srv = PipeConsole(srv_args, f"s2_{label}")
            node = None
            try:
                srv.expect("undertow-server listening on", 10)
                node = subprocess.Popen(
                    node_args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                srv.expect("Connected to root node; entering console.", 20)
                srv.run_expect("detail", "Connected nodes: 1", 15)
                srv.run_expect("use 0", "Now using node 0", 10)

                srv.send("shell")
                srv.expect("Waiting for response", 15)
                srv.send(f"echo MODE_{label.upper()}_$((40+2))")
                srv.expect(f"MODE_{label.upper()}_42", 20)
                srv.send("exit")
                srv.run_expect("status", "Socks status:", 15)

                socks_port = free_port()
                srv.run_expect(
                    f"socks 127.0.0.1:{socks_port}", "Socks start successfully!", 20
                )
                sc = socks5_tcp_connect(
                    ("127.0.0.1", socks_port), "127.0.0.1", tcp_echo.addr[1]
                )
                sc.sendall(f"socks-{label}".encode())
                assert sc.recv(64) == f"socks-{label}".encode()
                sc.close()
                srv.run_expect("stopsocks y", "closed successfully", 15)

                fwd_port = free_port()
                srv.run_expect(
                    f"forward 127.0.0.1:{fwd_port} 127.0.0.1:{tcp_echo.addr[1]}",
                    "Forward start successfully!",
                    20,
                )
                verify_tcp_echo(("127.0.0.1", fwd_port), 64 * 1024)
                srv.run_expect("stopforward 0", "closed successfully", 15)

                rport = free_port()
                srv.run_expect(
                    f"backward {rport} {tcp_echo.addr[1]}",
                    "Backward start successfully!",
                    20,
                )
                verify_tcp_echo(("127.0.0.1", rport), 32 * 1024)
                srv.run_expect("stopbackward 0", "Backward stop completed", 15)

                sha = verify_file_roundtrip(srv, work, label, 2 * 1024 * 1024 + 54321, 60)
                srv.run_expect("exit y", "BYE!", 15)
                assert srv.wait_exit(15) == 0
                pass_step(
                    f"mode `{wire}` (tls={tls}): shell + socks + forward + backward + 2.5MiB file up/down ({sha[:12]}...)"
                )
            finally:
                srv.kill()
                if node is not None and node.poll() is None:
                    node.kill()
                    node.wait(timeout=3)
    finally:
        tcp_echo.close()
        shutil.rmtree(work, ignore_errors=True)


def scenario_upstream_proxies_and_active_server(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Scenario 3] Upstream proxies (`--socks5-proxy` auth & `--http-proxy` CONNECT) + Active Server (`-c`) <-> Passive Node (`-l`)",
        flush=True,
    )
    tcp_echo = TcpEchoServer()
    socks_proxy = MiniSocks5AuthProxy("pxuser", "pxpass")
    http_proxy = MiniHttpConnectProxy()
    work = Path(tempfile.mkdtemp(prefix="ut_e2e_s3_proxy_"))
    try:
        cport = free_port()
        srv_a = PipeConsole(
            [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{cport}",
                "-s",
                "s3a-proxy",
                "--down",
                "ws",
                "--tls-enable",
            ],
            "s3a_srv",
        )
        node_a = None
        try:
            srv_a.expect("undertow-server listening on", 10)
            node_a = subprocess.Popen(
                [
                    str(node_bin),
                    "-c",
                    f"127.0.0.1:{cport}",
                    "-s",
                    "s3a-proxy",
                    "-up",
                    "ws",
                    "--tls-enable",
                    "--socks5-proxy",
                    f"{socks_proxy.addr[0]}:{socks_proxy.addr[1]}",
                    "--socks5-proxyu",
                    "pxuser",
                    "--socks5-proxyp",
                    "pxpass",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            srv_a.expect("Connected to root node; entering console.", 20)
            srv_a.run_expect("use 0", "Now using node 0", 10)
            fwd_port = free_port()
            srv_a.run_expect(
                f"forward 127.0.0.1:{fwd_port} 127.0.0.1:{tcp_echo.addr[1]}",
                "Forward start successfully!",
                20,
            )
            verify_tcp_echo(("127.0.0.1", fwd_port), 64 * 1024)
            srv_a.run_expect("stopforward 0", "closed successfully", 15)
            verify_file_roundtrip(srv_a, work, "via_socks5_proxy", 2 * 1024 * 1024 + 999, 60)
            assert socks_proxy.bytes_relayed[0] > 4 * 1024 * 1024
            srv_a.run_expect("exit y", "BYE!", 15)
            assert srv_a.wait_exit(15) == 0
            pass_step(
                f"node `--socks5-proxy` (user/pass auth) + WS+TLS + 2MiB file up/down ({socks_proxy.bytes_relayed[0]} proxy bytes)"
            )
        finally:
            srv_a.kill()
            if node_a is not None and node_a.poll() is None:
                node_a.kill()

        nport = free_port()
        node_b = subprocess.Popen(
            [
                str(node_bin),
                "-l",
                f"127.0.0.1:{nport}",
                "-s",
                "s3b-http-px",
                "-up",
                "http",
                "-down",
                "http",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        srv_b = None
        try:
            assert "node listening on" in node_b.stdout.readline()
            srv_b = PipeConsole(
                [
                    str(srv_bin),
                    "-c",
                    f"127.0.0.1:{nport}",
                    "-s",
                    "s3b-http-px",
                    "--down",
                    "http",
                    "--http-proxy",
                    f"{http_proxy.addr[0]}:{http_proxy.addr[1]}",
                ],
                "s3b_srv",
            )
            srv_b.expect("Connected to root node; entering console.", 20)
            srv_b.run_expect("use 0", "Now using node 0", 10)
            srv_b.send("shell")
            srv_b.expect("Waiting for response", 15)
            srv_b.send("echo ACTIVE_SRV_HTTP_PROXY_$((19*3))")
            srv_b.expect("ACTIVE_SRV_HTTP_PROXY_57", 20)
            srv_b.send("exit")
            srv_b.run_expect("status", "Socks status:", 15)

            verify_file_roundtrip(srv_b, work, "via_http_proxy", 2 * 1024 * 1024 + 321, 60)
            assert http_proxy.bytes_relayed[0] > 4 * 1024 * 1024
            srv_b.run_expect("exit y", "BYE!", 15)
            assert srv_b.wait_exit(15) == 0
            pass_step(
                f"active `undertow-server -c --http-proxy` -> passive `undertow-node -l` (HTTP wire) + 2MiB file up/down ({http_proxy.bytes_relayed[0]} proxy bytes)"
            )
        finally:
            if srv_b is not None:
                srv_b.kill()
            if node_b.poll() is None:
                node_b.kill()
    finally:
        socks_proxy.close()
        http_proxy.close()
        tcp_echo.close()
        shutil.rmtree(work, ignore_errors=True)


def scenario_port_reuse_and_gbk_shell(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Scenario 4] Real binary Port Reuse (`--rehost`/`--report` fallback + takeover) & GBK Shell (`-cs gbk`)",
        flush=True,
    )
    work = Path(tempfile.mkdtemp(prefix="ut_e2e_s4_reuse_gbk_"))
    try:
        reuse_ip = find_local_reuse_ip()
        assert reuse_ip is not None, "no usable non-loopback local IPv4 address for --rehost test"
        backend = HttpBackendServer("REUSE_FALLBACK_BACKEND_ALIVE")
        rnode = None
        rsrv = None
        try:
            rnode = subprocess.Popen(
                [
                    str(node_bin),
                    "--rehost",
                    reuse_ip,
                    "--report",
                    str(backend.port),
                    "-s",
                    "s4-reuse-secret",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            assert "node listening on" in rnode.stdout.readline()

            hs = socket.create_connection((reuse_ip, backend.port), timeout=10)
            hs.settimeout(10)
            hs.sendall(b"GET /health HTTP/1.1\r\nHost: example.local\r\n\r\n")
            hresp = b""
            while True:
                chunk = hs.recv(4096)
                if not chunk:
                    break
                hresp += chunk
            hs.close()
            assert b"REUSE_FALLBACK_BACKEND_ALIVE" in hresp

            rsrv = PipeConsole(
                [str(srv_bin), "-c", f"{reuse_ip}:{backend.port}", "-s", "s4-reuse-secret"],
                "s4_reuse_srv",
            )
            rsrv.expect("Connected to root node; entering console.", 20)
            rsrv.run_expect("use 0", "Now using node 0", 10)
            verify_file_roundtrip(rsrv, work, "port_reuse", 2 * 1024 * 1024 + 77, 60)

            hs2 = socket.create_connection((reuse_ip, backend.port), timeout=10)
            hs2.settimeout(10)
            hs2.sendall(b"GET /concurrent HTTP/1.1\r\nHost: example.local\r\n\r\n")
            hresp2 = hs2.recv(4096)
            hs2.close()
            assert b"REUSE_FALLBACK_BACKEND_ALIVE" in hresp2
            assert backend.hits >= 2

            rsrv.run_expect("exit y", "BYE!", 15)
            assert rsrv.wait_exit(15) == 0
            pass_step(
                f"`--rehost {reuse_ip} --report {backend.port}`: HTTP fallback ({backend.hits} hits) + tunnel takeover + 2MiB file up/down"
            )
        finally:
            if rsrv is not None:
                rsrv.kill()
            if rnode is not None and rnode.poll() is None:
                rnode.kill()
            backend.close()

        cport = free_port()
        gsrv = PipeConsole(
            [str(srv_bin), "-l", f"127.0.0.1:{cport}", "-s", "s4-gbk-secret"],
            "s4_gbk_srv",
        )
        gnode = None
        try:
            gsrv.expect("undertow-server listening on", 10)
            gnode = subprocess.Popen(
                [
                    str(node_bin),
                    "-c",
                    f"127.0.0.1:{cport}",
                    "-s",
                    "s4-gbk-secret",
                    "-cs",
                    "gbk",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            gsrv.expect("Connected to root node; entering console.", 20)
            gsrv.run_expect("use 0", "Now using node 0", 10)
            gsrv.send("shell")
            gsrv.expect("Waiting for response", 15)
            gsrv.send(r"printf '\326\320\316\304\262\342\312\324\n'")
            gsrv.expect("中文测试", 15)
            gsrv.send("printf '%s_GBK_IN_OK\\n' \"$(head -c 8 | od -An -tx1 | tr -d ' \\t\\n')\"")
            gsrv.send("中文测试")
            gsrv.expect("d6d0cec4b2e2cad4_GBK_IN_OK", 15)
            gsrv.send("exit")
            gsrv.run_expect("exit y", "BYE!", 15)
            assert gsrv.wait_exit(15) == 0
            assert "\ufffd" not in gsrv.all_bytes.decode("utf-8", errors="strict")
            pass_step("`-cs gbk` real binary shell: bidirectional UTF-8 <-> GBK transcoding with zero U+FFFD")
        finally:
            gsrv.kill()
            if gnode is not None and gnode.poll() is None:
                gnode.kill()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def scenario_deep_5tier_branching_heterogeneous_network(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Scenario 5] 5-Tier Deep + Dual-Branch Heterogeneous Network (8 processes: WS+TLS -> HTTP+TLS -> RAW+TLS -> WS+TLS -> HTTP+TLS)",
        flush=True,
    )
    tcp_echo = TcpEchoServer()
    udp_echo = UdpEchoServer()
    work = Path(tempfile.mkdtemp(prefix="ut_e2e_s5_5tier_"))
    procs: list[subprocess.Popen] = []
    srv: PipeConsole | None = None
    mid_relay: ToggleTcpRelay | None = None
    sec = "s5-5tier-secret"
    try:
        cport = free_port()
        srv = PipeConsole(
            [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{cport}",
                "-s",
                sec,
                "--down",
                "ws",
                "--tls-enable",
                "--domain",
                "localhost",
                "--heartbeat",
            ],
            "s5_srv",
        )
        srv.expect("undertow-server listening on", 10)

        n0 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{cport}",
                "-s",
                sec,
                "-up",
                "ws",
                "-down",
                "http",
                "--tls-enable",
                "--domain",
                "localhost",
                "--reconnect",
                "1",
                "--memo",
                "tier1-edge-gw",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n0)
        srv.expect("Connected to root node; entering console.", 20)

        n0_lport = free_port()
        srv.run_expect("use 0", "Now using node 0", 10)
        srv.run_expect(f"listen 127.0.0.1:{n0_lport}", "Node is listening on", 15)
        mid_relay = ToggleTcpRelay(("127.0.0.1", n0_lport))

        n1 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"{mid_relay.addr[0]}:{mid_relay.addr[1]}",
                "-s",
                sec,
                "-up",
                "http",
                "-down",
                "raw",
                "--tls-enable",
                "--domain",
                "localhost",
                "--reconnect",
                "1",
                "--memo",
                "tier2A-dmz",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n1)
        srv.expect("Node id is 1", 15)

        p2 = free_port()
        n2 = subprocess.Popen(
            [
                str(node_bin),
                "-l",
                f"127.0.0.1:{p2}",
                "-s",
                sec,
                "-up",
                "raw",
                "-down",
                "ws",
                "--tls-enable",
                "--domain",
                "localhost",
                "--memo",
                "tier3A-app",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(n2)
        assert "node listening on" in n2.stdout.readline()
        srv.run_expect("use 1", "Now using node 1", 10)
        srv.run_expect(f"connect 127.0.0.1:{p2}", "Connect command succeeded", 20)
        srv.run_expect("detail", "Connected nodes: 3", 15)

        n2_lport = free_port()
        srv.run_expect("use 2", "Now using node 2", 10)
        srv.run_expect(f"listen 127.0.0.1:{n2_lport}", "Node is listening on", 15)
        n3 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{n2_lport}",
                "-s",
                sec,
                "-up",
                "ws",
                "-down",
                "http",
                "--tls-enable",
                "--domain",
                "localhost",
                "--memo",
                "tier4A-relay",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n3)
        srv.expect("Node id is 3", 20)

        p4 = free_port()
        n4 = subprocess.Popen(
            [
                str(node_bin),
                "-l",
                f"127.0.0.1:{p4}",
                "-s",
                sec,
                "-up",
                "http",
                "-down",
                "raw",
                "--tls-enable",
                "--domain",
                "localhost",
                "--memo",
                "tier5A-core-db",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(n4)
        assert "node listening on" in n4.stdout.readline()
        srv.run_expect("use 3", "Now using node 3", 10)
        srv.run_expect(f"connect 127.0.0.1:{p4}", "Connect command succeeded", 25)
        srv.run_expect("detail", "Connected nodes: 5", 15)

        p5 = free_port()
        n5 = subprocess.Popen(
            [
                str(node_bin),
                "-l",
                f"127.0.0.1:{p5}",
                "-s",
                sec,
                "-up",
                "http",
                "-down",
                "raw",
                "--tls-enable",
                "--domain",
                "localhost",
                "--memo",
                "tier2B-branch",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(n5)
        assert "node listening on" in n5.stdout.readline()
        srv.run_expect("use 0", "Now using node 0", 10)
        srv.run_expect(f"connect 127.0.0.1:{p5}", "Connect command succeeded", 20)
        srv.run_expect("detail", "Connected nodes: 6", 15)

        p6 = free_port()
        n6 = subprocess.Popen(
            [
                str(node_bin),
                "-l",
                f"127.0.0.1:{p6}",
                "-s",
                sec,
                "-up",
                "raw",
                "-down",
                "raw",
                "--tls-enable",
                "--domain",
                "localhost",
                "--memo",
                "tier3B-leaf",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(n6)
        assert "node listening on" in n6.stdout.readline()
        srv.run_expect("use 5", "Now using node 5", 10)
        srv.run_expect(f"connect 127.0.0.1:{p6}", "Connect command succeeded", 20)
        srv.run_expect("detail", "Connected nodes: 7", 15)
        deadline = time.time() + 10.0
        while True:
            topo_out = srv.run_expect("topo", "controller", 10)
            if "tier5A-core-db" in topo_out:
                break
            assert time.time() < deadline, f"timed out waiting for tier5A-core-db MYINFO in topo:\n{topo_out}"
            time.sleep(0.1)
        pass_step(
            "7-node, 5-tier + dual-branch heterogeneous tree online (`WS+TLS -> HTTP+TLS -> RAW+TLS -> WS+TLS -> HTTP+TLS`)"
        )

        srv.run_expect("use 4", "Now using node 4", 10)
        srv.send("shell")
        srv.expect("Waiting for response", 15)
        srv.send("echo FIVE_TIER_SH_$((1024*5))")
        srv.expect("FIVE_TIER_SH_5120", 20)
        srv.send("exit")
        srv.run_expect("status", "Socks status:", 15)

        socks_port = free_port()
        srv.run_expect(
            f"socks 127.0.0.1:{socks_port} tier5u tier5p", "Socks start successfully!", 20
        )
        sc = socks5_tcp_connect(
            ("127.0.0.1", socks_port), "127.0.0.1", tcp_echo.addr[1], "tier5u", "tier5p"
        )
        verify_payload = os.urandom(128 * 1024)
        sc.sendall(verify_payload)
        got = b""
        while len(got) < len(verify_payload):
            chunk = sc.recv(65536)
            assert chunk
            got += chunk
        assert got == verify_payload
        sc.close()

        uctrl, urelay = socks5_udp_associate(("127.0.0.1", socks_port), "tier5u", "tier5p")
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.settimeout(10)
        us.sendto(udp_encap(udp_echo.addr, b"5tier-udp-pkt"), urelay)
        pkt, _ = us.recvfrom(4096)
        assert udp_decap(pkt) == b"5tier-udp-pkt"
        us.close()
        uctrl.close()
        srv.run_expect("stopsocks y", "closed successfully", 15)

        fwd_port = free_port()
        srv.run_expect(
            f"forward 127.0.0.1:{fwd_port} 127.0.0.1:{tcp_echo.addr[1]}",
            "Forward start successfully!",
            20,
        )
        verify_tcp_echo(("127.0.0.1", fwd_port), 256 * 1024)
        srv.run_expect("stopforward 0", "closed successfully", 15)

        rport = free_port()
        srv.run_expect(
            f"backward {rport} {tcp_echo.addr[1]}", "Backward start successfully!", 20
        )
        verify_tcp_echo(("127.0.0.1", rport), 64 * 1024)
        srv.run_expect("stopbackward 0", "Backward stop completed", 15)
        pass_step("5-hop shell + SOCKS5 TCP/UDP + forward (256KiB) + backward (64KiB)")

        size_64m = 64 * 1024 * 1024 + 7777
        src64 = work / "five_hop_64m_src.bin"
        rem64 = work / "five_hop_64m_rem.bin"
        dl64 = work / "five_hop_64m_dl.bin"
        d64 = os.urandom(size_64m)
        sha64 = hashlib.sha256(d64).hexdigest()
        src64.write_bytes(d64)
        del d64

        t0 = time.perf_counter()
        srv.run_expect(f'upload "{src64}" "{rem64}"', "Upload completed", 120)
        t_up = time.perf_counter() - t0
        assert sha256_file(rem64) == sha64

        t1 = time.perf_counter()
        srv.run_expect(f'download "{rem64}" "{dl64}"', "Download completed", 120)
        t_dl = time.perf_counter() - t1
        assert sha256_file(dl64) == sha64

        mb = size_64m / (1024 * 1024)
        rss_summary = (
            f"SRV={rss_mb(srv.proc.pid):.1f}M, N0={rss_mb(n0.pid):.1f}M, N1={rss_mb(n1.pid):.1f}M, "
            f"N2={rss_mb(n2.pid):.1f}M, N3={rss_mb(n3.pid):.1f}M, N4={rss_mb(n4.pid):.1f}M"
        )
        pass_step(
            f"5-hop 64MiB file up ({mb/t_up:.1f} MiB/s) + 0ms dl ({mb/t_dl:.1f} MiB/s) SHA-256 ok | RSS: {rss_summary}"
        )

        mid_relay.set_enabled(False)
        srv.expect("Node offline: id=1", 15)
        srv.run_expect("detail", "Connected nodes: 3", 15)
        srv.run_expect("use 6", "Now using node 6", 10)
        verify_file_roundtrip(srv, work, "branch_b_isolated_16m", 16 * 1024 * 1024 + 513, 60)
        pass_step("mid-tier N0<->N1 link severed: 4-tier Branch A cascaded offline while Branch B transferred 16MiB uninterrupted")

        mid_relay.set_enabled(True)
        srv.expect("Node 4 is reonline!", 25)
        srv.run_expect("detail", "Connected nodes: 7", 15)
        srv.run_expect("topo", "tier4A-relay", 10)
        srv.run_expect("use 4", "Now using node 4", 10)
        verify_file_roundtrip(srv, work, "post_recovery_5hop_16m", 16 * 1024 * 1024 + 909, 60)
        pass_step("mid-tier link healed: 4-tier subtree cascaded reonline (IDs 1..4 preserved) & 5-hop 16MiB file verified")

        srv.run_expect("exit y", "BYE!", 15)
        assert srv.wait_exit(15) == 0
    finally:
        if mid_relay is not None:
            mid_relay.close()
        if srv is not None:
            srv.kill()
        for p in procs:
            if p.poll() is None:
                p.kill()
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass
        tcp_echo.close()
        udp_echo.close()
        shutil.rmtree(work, ignore_errors=True)


def scenario_active_server_passive_multitier_and_reverse_backward(
    node_bin: Path, srv_bin: Path
) -> None:
    print(
        "[Scenario 6] Forward-Dialed All-Passive 3-Tier Chain (`undertow-server -c -> N0 -l -> N1 -l -> N2 -l`): 16x2MiB reverse `backward` stress & active-server reconnect",
        flush=True,
    )
    tcp_echo = TcpEchoServer()
    work = Path(tempfile.mkdtemp(prefix="ut_e2e_s6_passive_"))
    procs: list[subprocess.Popen] = []
    srv: PipeConsole | None = None
    root_relay: ToggleTcpRelay | None = None
    sec = "s6-allpassive-sec"
    try:
        ports = [free_port(), free_port(), free_port()]
        for p in ports:
            proc = subprocess.Popen(
                [
                    str(node_bin),
                    "-l",
                    f"127.0.0.1:{p}",
                    "-s",
                    sec,
                    "-up",
                    "raw",
                    "-down",
                    "raw",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            procs.append(proc)
            assert "node listening on" in proc.stdout.readline()

        root_relay = ToggleTcpRelay(("127.0.0.1", ports[0]))
        srv = PipeConsole(
            [
                str(srv_bin),
                "-c",
                f"{root_relay.addr[0]}:{root_relay.addr[1]}",
                "-s",
                sec,
                "--reconnect-interval",
                "1",
            ],
            "s6_srv",
        )
        srv.expect("Connected to root node; entering console.", 20)
        srv.run_expect("use 0", "Now using node 0", 10)
        srv.run_expect(f"connect 127.0.0.1:{ports[1]}", "Connect command succeeded", 15)
        srv.run_expect("use 1", "Now using node 1", 10)
        srv.run_expect(f"connect 127.0.0.1:{ports[2]}", "Connect command succeeded", 15)
        srv.run_expect("detail", "Connected nodes: 3", 15)
        pass_step("all-passive 3-tier chain (`undertow-server -c -> N0 -l -> N1 -l -> N2 -l`) online")

        srv.run_expect("use 2", "Now using node 2", 10)
        rport = free_port()
        srv.run_expect(
            f"backward {rport} {tcp_echo.addr[1]}", "Backward start successfully!", 20
        )

        errors: list[BaseException] = []
        t_bwd0 = time.perf_counter()

        def reverse_worker(idx: int) -> None:
            try:
                verify_tcp_echo(("127.0.0.1", rport), 2 * 1024 * 1024 + idx * 137)
            except BaseException as exc:
                errors.append(exc)

        workers = [threading.Thread(target=reverse_worker, args=(i,)) for i in range(16)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=60)
            assert not w.is_alive()
        assert not errors, f"reverse concurrent backward errors: {errors}"
        dt_bwd = time.perf_counter() - t_bwd0
        srv.run_expect("stopbackward 0", "Backward stop completed", 15)
        pass_step(
            f"16-stream concurrent 32MiB reverse `backward` (64MiB bidirectional) over 3 hops verified in {dt_bwd:.2f}s ({64.0/dt_bwd:.1f} MiB/s)"
        )

        root_relay.sever_all()
        srv.expect("Root node offline", 15)
        srv.expect("reconnect=true", 20)
        srv.expect("Node 2 is reonline!", 20)
        srv.run_expect("detail", "Connected nodes: 3", 15)
        srv.run_expect("use 2", "Now using node 2", 10)
        verify_file_roundtrip(srv, work, "s6_after_active_srv_reconn_16m", 16 * 1024 * 1024 + 71, 60)
        pass_step(
            "active `undertow-server -c` <-> passive `N0 -l` root reconnect restored all 3 passive tiers & 16MiB file verified"
        )

        srv.run_expect("exit y", "BYE!", 15)
        assert srv.wait_exit(15) == 0
    finally:
        if root_relay is not None:
            root_relay.close()
        if srv is not None:
            srv.kill()
        for p in procs:
            if p.poll() is None:
                p.kill()
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass
        tcp_echo.close()
        shutil.rmtree(work, ignore_errors=True)


def scenario_quic_mixed_multihop_and_zerotrust(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Scenario 7] 3-Hop Mixed `QUIC -> WSS(--ws-path) -> RAW` Zero-Trust Chain (`--server-pubkey`, `--id-file`, `--file-root`, `--audit-log`)",
        flush=True,
    )
    import json
    import re

    tcp_echo = TcpEchoServer()
    udp_echo = UdpEchoServer()
    work = Path(tempfile.mkdtemp(prefix="ut_e2e_s7_quic_zt_"))
    sandbox_root = work / "sandbox"
    sandbox_root.mkdir(parents=True, exist_ok=True)
    audit_path = work / "audit.jsonl"
    srv_id_path = work / "server.identity"
    n0_id_path = work / "node0.identity"
    procs: list[subprocess.Popen] = []
    srv: PipeConsole | None = None
    sec = "s7-quic-zt-secret"
    admin_tok = "s7-independent-admin-token-99"
    try:
        # Start server with `--no-wait` and encrypted TCP `--control-addr` requiring `--admin-token`.
        qport = free_udp_port()
        ctrl_port = free_port()
        srv = PipeConsole(
            [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{qport}",
                "-s",
                sec,
                "--down",
                "quic",
                "--domain",
                "localhost",
                "--no-wait",
                "--control-addr",
                f"127.0.0.1:{ctrl_port}",
                "--admin-token",
                admin_tok,
                "--id-file",
                str(srv_id_path),
                "--audit-log",
                str(audit_path),
            ],
            "s7_srv",
        )
        srv.expect("Control TCP listening on", 10)

        # Trying to attach over TCP using data-plane `-s` instead of `--admin-token` must fail!
        bad_attach = subprocess.run(
            [
                str(srv_bin),
                "attach",
                "--control-addr",
                f"127.0.0.1:{ctrl_port}",
                "-s",
                sec,
                "-e",
                "identity",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert bad_attach.returncode != 0, "TCP attach with fleet -s instead of --admin-token must fail"

        # Query server Ed25519 pubkey via `attach --json` using `--admin-token` before any node joins.
        good_attach = subprocess.run(
            [
                str(srv_bin),
                "attach",
                "--control-addr",
                f"127.0.0.1:{ctrl_port}",
                "--admin-token",
                admin_tok,
                "--json",
                "-e",
                "identity",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        ndjson_events = [json.loads(line) for line in good_attach.stdout.splitlines() if line.strip()]
        joined_lines = "\n".join(
            "\n".join(ev.get("lines", [])) for ev in ndjson_events if ev.get("type") == "command_done"
        )
        m = re.search(r"Server Ed25519 public key:\s*([0-9a-fA-F]{64})", joined_lines)
        assert m, f"failed to extract server Ed25519 pubkey from attach --json:\n{good_attach.stdout}"
        srv_pubkey = m.group(1)

        # Hop 0: Active QUIC upstream (pinned --server-pubkey) -> downstream WSS with custom --ws-path.
        n0 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{qport}",
                "-s",
                sec,
                "-up",
                "quic",
                "-down",
                "wss",
                "--ws-path",
                "/ut-zt-hop1",
                "--domain",
                "localhost",
                "--server-pubkey",
                srv_pubkey,
                "--id-file",
                str(n0_id_path),
                "--memo",
                "quic-edge-0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n0)
        srv.expect("Root node online", 20)
        srv.run_expect("use 0", "Now using node 0", 10)
        n0_ws_port = free_port()
        srv.run_expect(f"listen 127.0.0.1:{n0_ws_port}", "Node is listening on", 15)

        # Hop 1: Active WSS (--ws-path /ut-zt-hop1) -> downstream plain Noise-AEAD RAW (per-hop TLS mixing!).
        n1 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{n0_ws_port}",
                "-s",
                sec,
                "-up",
                "wss",
                "-down",
                "raw",
                "--ws-path",
                "/ut-zt-hop1",
                "--domain",
                "localhost",
                "--memo",
                "wss-mid-1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n1)
        srv.expect("Node id is 1", 20)

        # Hop 2: Passive RAW leaf locked to `--file-root`.
        p2 = free_port()
        n2 = subprocess.Popen(
            [
                str(node_bin),
                "-l",
                f"127.0.0.1:{p2}",
                "-s",
                sec,
                "-up",
                "raw",
                "-down",
                "raw",
                "--file-root",
                str(sandbox_root),
                "--memo",
                "raw-sandboxed-2",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(n2)
        assert "node listening on" in n2.stdout.readline()
        srv.run_expect("use 1", "Now using node 1", 10)
        srv.run_expect(f"connect 127.0.0.1:{p2}", "Connect command succeeded", 20)
        srv.run_expect("detail", "Connected nodes: 3", 15)
        pass_step(
            "3-hop mixed `QUIC (UDP) -> WSS (--ws-path) -> RAW` chain online with `--server-pubkey` Ed25519 pinning"
        )

        srv.run_expect("use 2", "Now using node 2", 10)
        srv.send("shell")
        srv.expect("Waiting for response", 15)
        srv.send("echo QUIC_MIXED_LEAF_$((128*8))")
        srv.expect("QUIC_MIXED_LEAF_1024", 20)
        srv.send("exit")
        srv.run_expect("status", "Socks status:", 15)

        socks_port = free_port()
        srv.run_expect(
            f"socks 127.0.0.1:{socks_port} qzuser qzSecret99",
            "Socks start successfully!",
            20,
        )
        sc = socks5_tcp_connect(
            ("127.0.0.1", socks_port), "127.0.0.1", tcp_echo.addr[1], "qzuser", "qzSecret99"
        )
        payload = os.urandom(128 * 1024)
        sc.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = sc.recv(65536)
            assert chunk
            got += chunk
        assert got == payload
        sc.close()

        uctrl, urelay = socks5_udp_associate(("127.0.0.1", socks_port), "qzuser", "qzSecret99")
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.settimeout(10)
        us.sendto(udp_encap(udp_echo.addr, b"quic-wss-raw-udp-ok"), urelay)
        pkt, _ = us.recvfrom(4096)
        assert udp_decap(pkt) == b"quic-wss-raw-udp-ok"
        us.close()
        uctrl.close()
        srv.run_expect("stopsocks y", "closed successfully", 15)

        fwd_port = free_port()
        srv.run_expect(
            f"forward 127.0.0.1:{fwd_port} 127.0.0.1:{tcp_echo.addr[1]}",
            "Forward start successfully!",
            20,
        )
        verify_tcp_echo(("127.0.0.1", fwd_port), 256 * 1024)
        srv.run_expect("stopforward 0", "closed successfully", 15)

        rport = free_port()
        srv.run_expect(
            f"backward {rport} {tcp_echo.addr[1]}", "Backward start successfully!", 20
        )
        verify_tcp_echo(("127.0.0.1", rport), 64 * 1024)
        srv.run_expect("stopbackward 0", "Backward stop completed", 15)

        # File upload/download inside `--file-root` succeeds; escaping `--file-root` fails closed.
        src8 = work / "s7_8m_src.bin"
        data8 = os.urandom(8 * 1024 * 1024 + 313)
        sha8 = hashlib.sha256(data8).hexdigest()
        src8.write_bytes(data8)
        rem_ok = sandbox_root / "allowed_8m.bin"
        dl_ok = work / "s7_8m_dl.bin"
        srv.run_expect(f'upload "{src8}" "{rem_ok}"', "Upload completed", 60)
        wait_sha256(rem_ok, sha8, 20)
        srv.run_expect(f'download "{rem_ok}" "{dl_ok}"', "Download completed", 60)
        wait_sha256(dl_ok, sha8, 20)

        outside = work / "escaped_outside.bin"
        srv.run_expect(f'upload "{src8}" "{outside}"', "Upload failed", 20)
        assert not outside.exists(), "--file-root escape must not create outside file"
        pass_step(
            "3-hop QUIC->WSS->RAW shell + SOCKS5 TCP/UDP + forward + backward + 8MiB sandboxed file roundtrip & escape block"
        )

        srv.run_expect("exit y", "BYE!", 15)
        assert srv.wait_exit(15) == 0

        audit_text = audit_path.read_text(encoding="utf-8")
        assert sec not in audit_text and admin_tok not in audit_text and "qzSecret99" not in audit_text
        records = [json.loads(line) for line in audit_text.splitlines() if line.strip()]
        actions = {r["action"] for r in records}
        assert {
            "control_access_rejected",
            "control_access_accepted",
            "node_online",
            "tunnel_opened",
            "tunnel_closed",
        }.issubset(actions), f"missing expected audit actions, got {actions}"
        pass_step(f"JSONL `--audit-log` & `attach --json` verified ({len(records)} redacted events, 0 secret leaks)")
    finally:
        if srv is not None:
            srv.kill()
        for p in procs:
            if p.poll() is None:
                p.kill()
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass
        tcp_echo.close()
        udp_echo.close()
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()

    env = dict(os.environ)
    if str(HOME / ".cargo/bin") not in env.get("PATH", ""):
        env["PATH"] = str(HOME / ".cargo/bin") + ":" + env.get("PATH", "")
    os.environ["PATH"] = env["PATH"]

    t0 = time.time()
    if not args.skip_build:
        print("[Build] Building release binaries (`undertow-server`, `undertow-node`)...", flush=True)
        subprocess.run(
            [CARGO, "build", "--release", "-p", "undertow-server", "-p", "undertow-node"],
            cwd=str(WS_ROOT),
            env=env,
            check=True,
            timeout=300,
        )

    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(WS_ROOT / "target")))
    node_bin = target_dir / "release/undertow-node"
    srv_bin = target_dir / "release/undertow-server"
    assert node_bin.exists() and srv_bin.exists(), "release binaries missing; run without --skip-build"

    scenario_multihop_raw(node_bin, srv_bin)
    scenario_all_wire_and_tls_modes(node_bin, srv_bin)
    scenario_upstream_proxies_and_active_server(node_bin, srv_bin)
    scenario_port_reuse_and_gbk_shell(node_bin, srv_bin)
    scenario_deep_5tier_branching_heterogeneous_network(node_bin, srv_bin)
    scenario_active_server_passive_multitier_and_reverse_backward(node_bin, srv_bin)
    scenario_quic_mixed_multihop_and_zerotrust(node_bin, srv_bin)

    print(
        f"\nALL 7 REAL-PROCESS SERVER+NODE E2E SCENARIOS PASSED in {time.time() - t0:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
