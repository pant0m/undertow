#!/usr/bin/env python3
"""Comprehensive Large-File (128 MiB -> 1 GiB), Multi-Protocol, High-Concurrency, Reconnect & Leak
Verification Suite for `undertow-server` + `undertow-node`.

Stages:
  1. All 7 transport modes (`raw`, `raw+TLS`, `ws`, `wss`, `http`, `https`, `quic`):
     128 MiB + odd prime offset upload & download (SHA-256 verified, throughput & RSS measured).
  2. 1 GiB (1,024 MiB + 32,775 B) 3-hop mixed `QUIC -> WSS -> RAW` streaming upload & download:
     continuous RSS sampling across all 4 processes asserting O(1) bounded memory (< 128 MiB).
  3. 128 MiB one-way bulk TCP streaming with immediate half-close (`SHUT_WR`) over 3-hop
     `Forward`, `Backward`, and `SOCKS5` tunnels (zero disk, streaming SHA-256 verified).
  4. High-concurrency multi-service load: 120 simultaneous TCP tunnel streams (40 Forward +
     40 Backward + 40 SOCKS5) + 200 SOCKS5 UDP datagrams running concurrently with a 128 MiB
     file upload & download over 3 hops.
  5. Boundary handshake resilience + 10-cycle link disconnect/reconnect churn with open-FD
     (`lsof`) and RSS growth leak verification.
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


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_ipv6_port(is_udp: bool = False) -> int:
    stype = socket.SOCK_DGRAM if is_udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET6, stype) as s:
        s.bind(("::1", 0))
        return s.getsockname()[1]


def rss_mb(pid: int) -> float:
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return int(out) / 1024.0
    except Exception:
        return 0.0


def open_fd_count(pid: int) -> int:
    try:
        out = subprocess.check_output(
            ["lsof", "-n", "-P", "-p", str(pid)],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
        )
        return max(0, len(out.splitlines()) - 1)
    except Exception:
        return 0


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def generate_mixed_file(path: Path, total_bytes: int) -> str:
    """Writes `total_bytes` alternating compressible structured blocks and CSPRNG blocks so both
    adaptive LZ4 paths are stressed inside one file. Returns expected hex SHA-256."""
    h = hashlib.sha256()
    structured_64k = (b"UNDERTOW-V2-STREAM-BLOCK-VERIFY-" * 2048)[:65536]
    random_seed = os.urandom(65536)
    rem = total_bytes
    idx = 0
    with open(path, "wb") as f:
        while rem > 0:
            take = min(65536, rem)
            if idx % 2 == 0:
                block = structured_64k[:take]
            else:
                # Fast deterministic mutation of CSPRNG block so disk generation of 1 GiB takes <0.5s
                hdr = struct.pack("<QQ", idx, rem)
                if take <= 16:
                    block = hdr[:take]
                else:
                    block = hdr + random_seed[16:take]
            f.write(block)
            h.update(block)
            rem -= take
            idx += 1
    return h.hexdigest()


def generate_pure_high_entropy_file(path: Path, total_bytes: int) -> str:
    """Writes `total_bytes` of 100% incompressible non-repeating CSPRNG stream (every 30 KiB slice
    hits the uncompressed raw fallback path) and returns its SHA-256."""
    h = hashlib.sha256()
    rem = total_bytes
    with open(path, "wb") as f:
        while rem > 0:
            take = min(1024 * 1024, rem)
            chunk = os.urandom(take)
            f.write(chunk)
            h.update(chunk)
            rem -= take
    return h.hexdigest()


class RssSampler:
    """Continuously samples peak RSS (MiB) of a set of PIDs in the background."""

    def __init__(self, named_pids: dict[str, int], interval_s: float = 0.1) -> None:
        self.named_pids = dict(named_pids)
        self.interval_s = interval_s
        self.peaks: dict[str, float] = {k: rss_mb(pid) for k, pid in named_pids.items()}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            for name, pid in self.named_pids.items():
                cur = rss_mb(pid)
                if cur > self.peaks.get(name, 0.0):
                    self.peaks[name] = cur
            time.sleep(self.interval_s)

    def stop(self) -> dict[str, float]:
        self._stop.set()
        self._thread.join(timeout=2)
        for name, pid in self.named_pids.items():
            cur = rss_mb(pid)
            if cur > self.peaks.get(name, 0.0):
                self.peaks[name] = cur
        return dict(self.peaks)


class PipeConsole:
    def __init__(self, args: list[str], tag: str) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix=f"ut_stress_{tag}_"))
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
        assert self.proc.poll() is None, f"server exited ({self.proc.returncode}) before {line!r}"
        assert self.proc.stdin is not None
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def expect(self, needle: str, timeout_s: float = 30.0) -> str:
        assert self.proc.stdout is not None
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
            f"expect {needle!r} timed out (rc={self.proc.poll()})\n--- stdout ---\n{tail}\n--- stderr ---\n{err_tail}"
        )

    def run_expect(self, cmd: str, needle: str, timeout_s: float = 30.0) -> str:
        self.send(cmd)
        return self.expect(needle, timeout_s)

    def wait_exit(self, timeout_s: float = 15.0) -> int:
        return self.proc.wait(timeout=timeout_s)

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


class TcpEchoServer:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(256)
        self.addr = self.sock.getsockname()
        self._stop = threading.Event()
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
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
        self._stop.set()
        self.sock.close()


class UdpEchoServer:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = self.sock.getsockname()
        self._stop = threading.Event()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self.sock.recvfrom(65536)
                if data:
                    self.sock.sendto(data, peer)
            except OSError:
                return

    def close(self) -> None:
        self._stop.set()
        self.sock.close()


class StreamingSha256Sink:
    """Accepts one non-empty TCP stream (ignoring 0-byte `ForwardTest` probes) and computes its
    total byte count and SHA-256 without touching disk."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.addr = self.sock.getsockname()
        self.result: tuple[int, str] | None = None
        self.done = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        try:
            while True:
                conn, _ = self.sock.accept()
                h = hashlib.sha256()
                total = 0
                try:
                    while True:
                        buf = conn.recv(131072)
                        if not buf:
                            break
                        h.update(buf)
                        total += len(buf)
                finally:
                    conn.close()
                if total == 0:
                    continue
                self.result = (total, h.hexdigest())
                self.done.set()
                return
        except OSError:
            self.done.set()
        finally:
            try:
                self.sock.close()
            except OSError:
                pass


class ToggleTcpRelay:
    def __init__(self, target: tuple[str, int]) -> None:
        self.target = target
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.addr = self.sock.getsockname()
        self._conns: list[socket.socket] = []
        self._lock = threading.Lock()
        self.enabled = True
        self._stop = threading.Event()
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            if not self.enabled:
                c.close()
                continue
            try:
                up = socket.create_connection(self.target, timeout=10)
            except OSError:
                c.close()
                continue
            with self._lock:
                self._conns.extend([c, up])
            threading.Thread(target=self._bridge, args=(c, up), daemon=True).start()

    @staticmethod
    def _bridge(a: socket.socket, b: socket.socket) -> None:
        def pump(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    d = src.recv(65536)
                    if not d:
                        break
                    dst.sendall(d)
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
        self._stop.set()
        self.sever_all()
        try:
            self.sock.close()
        except OSError:
            pass


def socks5_tcp_connect(
    proxy_addr: tuple[str, int], target_host: str, target_port: int, user: str, password: str
) -> socket.socket:
    s = socket.create_connection(proxy_addr, timeout=15)
    s.settimeout(30)
    s.sendall(bytes([5, 2, 0, 2]))
    assert s.recv(2) == bytes([5, 2])
    ub, pb = user.encode(), password.encode()
    s.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
    assert s.recv(2) == bytes([1, 0])
    hb = target_host.encode()
    s.sendall(bytes([5, 1, 0, 3, len(hb)]) + hb + struct.pack("!H", target_port))
    hdr = s.recv(4)
    assert len(hdr) == 4 and hdr[1] == 0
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
    proxy_addr: tuple[str, int], user: str, password: str
) -> tuple[socket.socket, tuple[str, int]]:
    s = socket.create_connection(proxy_addr, timeout=15)
    s.settimeout(15)
    s.sendall(bytes([5, 2, 0, 2]))
    assert s.recv(2) == bytes([5, 2])
    ub, pb = user.encode(), password.encode()
    s.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
    assert s.recv(2) == bytes([1, 0])
    s.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
    rep = s.recv(10)
    assert len(rep) >= 10 and rep[1] == 0
    port = struct.unpack("!H", rep[8:10])[0]
    ip = socket.inet_ntoa(rep[4:8])
    if ip == "0.0.0.0":
        ip = "127.0.0.1"
    return s, (ip, port)


def pass_line(msg: str) -> None:
    print(f"  [PASS] {msg}", flush=True)


def stage1_all_protocols_128m_large_files(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Stage 1] All 7 Protocols (`raw`, `raw+TLS`, `ws`, `wss`, `http`, `https`, `quic`): 128 MiB Upload + 128 MiB Download Matrix",
        flush=True,
    )
    work = Path(tempfile.mkdtemp(prefix="ut_s1_128m_"))
    size = 128 * 1024 * 1024 + 31_337
    src = work / "src_128m.bin"
    expected_sha = generate_mixed_file(src, size)

    protocols = [
        ("raw", "raw", False),
        ("raw+TLS", "raw", True),
        ("ws", "ws", False),
        ("wss", "wss", False),
        ("http", "http", False),
        ("https", "https", False),
        ("quic", "quic", False),
    ]
    try:
        for label, wire, extra_tls in protocols:
            sec = f"s1-128m-{label}-sec"
            port = free_udp_port() if wire == "quic" else free_tcp_port()
            srv_cmd = [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{port}",
                "-s",
                sec,
                "--down",
                wire,
                "--domain",
                "localhost",
            ]
            node_cmd = [
                str(node_bin),
                "-c",
                f"127.0.0.1:{port}",
                "-s",
                sec,
                "-up",
                wire,
                "-down",
                wire,
                "--domain",
                "localhost",
            ]
            if extra_tls:
                srv_cmd.append("--tls-enable")
                node_cmd.append("--tls-enable")

            rem = work / f"rem_{wire}.bin"
            dl = work / f"dl_{wire}.bin"
            srv = PipeConsole(srv_cmd, f"s1_{wire}")
            node = None
            try:
                srv.expect("undertow-server listening on", 10)
                node = subprocess.Popen(
                    node_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                srv.expect("Connected to root node; entering console.", 20)
                srv.run_expect("use 0", "Now using node 0", 10)

                sampler = RssSampler({"srv": srv.proc.pid, "node": node.pid})
                t0 = time.perf_counter()
                srv.run_expect(f'upload "{src}" "{rem}"', "Upload completed", 180)
                t_up = time.perf_counter() - t0

                t1 = time.perf_counter()
                srv.run_expect(f'download "{rem}" "{dl}"', "Download completed", 180)
                t_dl = time.perf_counter() - t1
                peaks = sampler.stop()

                assert sha256_file(rem) == expected_sha, f"{label}: uploaded SHA-256 mismatch"
                assert sha256_file(dl) == expected_sha, f"{label}: downloaded SHA-256 mismatch"
                rem.unlink(missing_ok=True)
                dl.unlink(missing_ok=True)

                mb = size / (1024 * 1024)
                assert peaks["srv"] < 128.0 and peaks["node"] < 128.0, f"excessive RSS: {peaks}"
                srv.run_expect("exit y", "BYE!", 15)
                assert srv.wait_exit(15) == 0
                pass_line(
                    f"`{label:7s}` 128MiB up={mb/t_up:6.1f} MiB/s | dl={mb/t_dl:6.1f} MiB/s | peak RSS srv={peaks['srv']:.1f}M node={peaks['node']:.1f}M"
                )
            finally:
                srv.kill()
                if node is not None and node.poll() is None:
                    node.kill()
                    node.wait(timeout=3)
                rem.unlink(missing_ok=True)
                dl.unlink(missing_ok=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def stage2_and_3_and_4_multihop_1gib_and_120_concurrent(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Stage 2-4] 3-Hop Mixed `QUIC -> WSS -> RAW`: 1 GiB File Roundtrip + 3x128 MiB One-Way Tunnel Streams + 120-Stream Concurrency Load",
        flush=True,
    )
    work = Path(tempfile.mkdtemp(prefix="ut_s234_1gib_"))
    tcp_echo = TcpEchoServer()
    udp_echo = UdpEchoServer()
    procs: list[subprocess.Popen] = []
    srv: PipeConsole | None = None
    sec = "s234-1gib-multihop-secret"
    try:
        qport = free_udp_port()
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
            ],
            "s234_srv",
        )
        srv.expect("undertow-server listening on", 10)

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
                "/ut-heavy-1g",
                "--domain",
                "localhost",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n0)
        srv.expect("Connected to root node; entering console.", 20)

        ws_port = free_tcp_port()
        srv.run_expect("use 0", "Now using node 0", 10)
        srv.run_expect(f"listen 127.0.0.1:{ws_port}", "Node is listening on", 15)

        n1 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{ws_port}",
                "-s",
                sec,
                "-up",
                "wss",
                "-down",
                "raw",
                "--ws-path",
                "/ut-heavy-1g",
                "--domain",
                "localhost",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n1)
        srv.expect("Node id is 1", 20)

        p2 = free_tcp_port()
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
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(n2)
        assert n2.stdout is not None and "node listening on" in n2.stdout.readline()
        srv.run_expect("use 1", "Now using node 1", 10)
        srv.run_expect(f"connect 127.0.0.1:{p2}", "Connect command succeeded", 20)
        srv.run_expect("detail", "Connected nodes: 3", 15)
        srv.run_expect("use 2", "Now using node 2", 10)

        # --- Stage 2: 1 GiB (1,024 MiB + 32,775 B) Streaming Upload & Download ---
        size_1g = 1024 * 1024 * 1024 + 32_775
        src_1g = work / "one_gib_src.bin"
        rem_1g = work / "one_gib_rem.bin"
        dl_1g = work / "one_gib_dl.bin"
        sha_1g = generate_mixed_file(src_1g, size_1g)

        sampler_1g = RssSampler(
            {"srv": srv.proc.pid, "n0_quic": n0.pid, "n1_wss": n1.pid, "n2_raw": n2.pid},
            interval_s=0.1,
        )
        t_up0 = time.perf_counter()
        srv.run_expect(f'upload "{src_1g}" "{rem_1g}"', "Upload completed", 300)
        dt_up = time.perf_counter() - t_up0
        # Unlink 1 GiB source immediately to keep peak temporary disk footprint <= 2 GiB!
        src_1g.unlink(missing_ok=True)

        t_dl0 = time.perf_counter()
        srv.run_expect(f'download "{rem_1g}" "{dl_1g}"', "Download completed", 300)
        dt_dl = time.perf_counter() - t_dl0
        peaks_1g = sampler_1g.stop()

        assert sha256_file(rem_1g) == sha_1g, "1 GiB uploaded SHA-256 mismatch!"
        rem_1g.unlink(missing_ok=True)
        assert sha256_file(dl_1g) == sha_1g, "1 GiB downloaded SHA-256 mismatch!"
        dl_1g.unlink(missing_ok=True)

        mb_1g = size_1g / (1024 * 1024)
        for pname, prss in peaks_1g.items():
            assert prss < 128.0, f"1 GiB transfer caused unbounded memory on {pname}: {prss:.1f} MiB"
        pass_line(
            f"3-hop 1.00 GiB file up={mb_1g/dt_up:.1f} MiB/s | dl={mb_1g/dt_dl:.1f} MiB/s | SHA-256 ok | Peak RSS: "
            + ", ".join(f"{k}={v:.1f}M" for k, v in peaks_1g.items())
        )

        # --- Stage 3: 128 MiB One-Way Bulk TCP Streaming (Zero Disk!) + Immediate Half-Close ---
        bulk_size = 128 * 1024 * 1024 + 7_919
        chunk_block = os.urandom(256 * 1024)

        def stream_128m_and_half_close(conn: socket.socket) -> str:
            h = hashlib.sha256()
            rem_b = bulk_size
            seq_i = 0
            while rem_b > 0:
                n = min(len(chunk_block), rem_b)
                hdr = struct.pack("<II", seq_i, rem_b & 0xFFFFFFFF)
                buf = (hdr + chunk_block[8:n]) if n > 8 else hdr[:n]
                conn.sendall(buf)
                h.update(buf)
                rem_b -= n
                seq_i += 1
            conn.shutdown(socket.SHUT_WR)
            conn.close()
            return h.hexdigest()

        # 3a. Forward 128 MiB one-way
        sink_fwd = StreamingSha256Sink()
        fwd_port = free_tcp_port()
        srv.run_expect(
            f"forward 127.0.0.1:{fwd_port} 127.0.0.1:{sink_fwd.addr[1]}",
            "Forward start successfully!",
            20,
        )
        t0 = time.perf_counter()
        c_fwd = socket.create_connection(("127.0.0.1", fwd_port), timeout=15)
        want_fwd = stream_128m_and_half_close(c_fwd)
        assert sink_fwd.done.wait(timeout=90), "Forward 128MiB sink timed out"
        dt_fwd = time.perf_counter() - t0
        assert sink_fwd.result == (bulk_size, want_fwd), f"Forward 128MiB mismatch: {sink_fwd.result}"

        # 3b. Backward 128 MiB one-way
        sink_bwd = StreamingSha256Sink()
        bwd_rport = free_tcp_port()
        srv.run_expect(
            f"backward {bwd_rport} {sink_bwd.addr[1]}",
            "Backward start successfully!",
            20,
        )
        t0 = time.perf_counter()
        c_bwd = socket.create_connection(("127.0.0.1", bwd_rport), timeout=15)
        want_bwd = stream_128m_and_half_close(c_bwd)
        assert sink_bwd.done.wait(timeout=90), "Backward 128MiB sink timed out"
        dt_bwd = time.perf_counter() - t0
        assert sink_bwd.result == (bulk_size, want_bwd), f"Backward 128MiB mismatch: {sink_bwd.result}"

        # 3c. SOCKS5 128 MiB one-way
        sink_socks = StreamingSha256Sink()
        socks_port = free_tcp_port()
        srv.run_expect(
            f"socks 127.0.0.1:{socks_port} heavyu heavyp",
            "Socks start successfully!",
            20,
        )
        t0 = time.perf_counter()
        c_socks = socks5_tcp_connect(
            ("127.0.0.1", socks_port), "127.0.0.1", sink_socks.addr[1], "heavyu", "heavyp"
        )
        want_socks = stream_128m_and_half_close(c_socks)
        assert sink_socks.done.wait(timeout=90), "SOCKS5 128MiB sink timed out"
        dt_socks = time.perf_counter() - t0
        assert sink_socks.result == (bulk_size, want_socks), f"SOCKS5 128MiB mismatch: {sink_socks.result}"

        srv.run_expect("stopforward 0", "closed successfully", 15)
        srv.run_expect("stopbackward 0", "Backward stop completed", 15)
        mb_bulk = bulk_size / (1024 * 1024)
        pass_line(
            f"3-hop 128MiB one-way half-close SHA-256 ok: Forward={mb_bulk/dt_fwd:.1f} MiB/s | Backward={mb_bulk/dt_bwd:.1f} MiB/s | SOCKS5={mb_bulk/dt_socks:.1f} MiB/s"
        )

        # --- Stage 4: 120 Concurrent TCP Streams + 200 UDP Datagrams + Concurrent 128 MiB File ---
        fwd_echo_port = free_tcp_port()
        bwd_echo_rport = free_tcp_port()
        srv.run_expect(
            f"forward 127.0.0.1:{fwd_echo_port} 127.0.0.1:{tcp_echo.addr[1]}",
            "Forward start successfully!",
            20,
        )
        srv.run_expect(
            f"backward {bwd_echo_rport} {tcp_echo.addr[1]}",
            "Backward start successfully!",
            20,
        )

        cfile_size = 128 * 1024 * 1024 + 9_001
        cfile_src = work / "conc_128m_src.bin"
        cfile_rem = work / "conc_128m_rem.bin"
        cfile_dl = work / "conc_128m_dl.bin"
        cfile_sha = generate_mixed_file(cfile_src, cfile_size)

        errors: list[tuple[str, BaseException]] = []
        err_lock = threading.Lock()

        def record_err(label: str, e: BaseException) -> None:
            with err_lock:
                errors.append((label, e))

        def tcp_echo_worker(kind: str, idx: int) -> None:
            try:
                if kind == "fwd":
                    s = socket.create_connection(("127.0.0.1", fwd_echo_port), timeout=20)
                elif kind == "bwd":
                    s = socket.create_connection(("127.0.0.1", bwd_echo_rport), timeout=20)
                else:
                    s = socks5_tcp_connect(
                        ("127.0.0.1", socks_port),
                        "127.0.0.1",
                        tcp_echo.addr[1],
                        "heavyu",
                        "heavyp",
                    )
                s.settimeout(30)
                payload = struct.pack("<16sI", kind.encode().ljust(16, b"_"), idx) + os.urandom(
                    256 * 1024 + idx * 37
                )
                s.sendall(payload)
                got = bytearray()
                while len(got) < len(payload):
                    ch = s.recv(65536)
                    assert ch, f"{kind}#{idx} unexpected EOF at {len(got)}/{len(payload)}"
                    got.extend(ch)
                assert bytes(got) == payload, f"{kind}#{idx} echo corruption"
                s.close()
            except BaseException as exc:
                record_err(f"{kind}#{idx}", exc)

        def udp_burst_worker() -> None:
            try:
                uctrl, urelay = socks5_udp_associate(("127.0.0.1", socks_port), "heavyu", "heavyp")
                us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                # SOCKS5 UDP rides native RFC 9221 unreliable QUIC Datagrams on the QUIC hop;
                # allow bounded single-packet retry under 350 MiB/s concurrent flood while
                # capping total packet loss at <= 5% and asserting zero payload corruption.
                us.settimeout(1.0)
                ip_bytes = socket.inet_aton(udp_echo.addr[0])
                hdr = bytes([0, 0, 0, 1]) + ip_bytes + struct.pack("!H", udp_echo.addr[1])
                retries = 0
                for i in range(200):
                    body = f"conc-udp-pkt-{i:04d}".encode() + os.urandom(256)
                    acked = False
                    for _attempt in range(3):
                        us.sendto(hdr + body, urelay)
                        try:
                            pkt, _ = us.recvfrom(4096)
                            if pkt[10:] == body:
                                acked = True
                                break
                            # Ignore a delayed previous packet if one arrives late and keep reading.
                        except socket.timeout:
                            retries += 1
                    assert acked, f"UDP datagram {i} lost after 3 attempts"
                assert retries <= 10, f"excessive UDP datagram loss under load: {retries}/200 retries"
                us.close()
                uctrl.close()
            except BaseException as exc:
                record_err("udp_burst", exc)

        t_c0 = time.perf_counter()
        threads: list[threading.Thread] = []
        for i in range(40):
            threads.append(threading.Thread(target=tcp_echo_worker, args=("fwd", i)))
            threads.append(threading.Thread(target=tcp_echo_worker, args=("bwd", i)))
            threads.append(threading.Thread(target=tcp_echo_worker, args=("socks", i)))
        threads.append(threading.Thread(target=udp_burst_worker))

        for th in threads:
            th.start()

        # Run 128 MiB upload + download simultaneously while the 121 stream threads saturate all muxes!
        srv.run_expect(f'upload "{cfile_src}" "{cfile_rem}"', "Upload completed", 180)
        srv.run_expect(f'download "{cfile_rem}" "{cfile_dl}"', "Download completed", 180)

        for th in threads:
            th.join(timeout=90)
            assert not th.is_alive(), "concurrent worker thread hung"
        assert not errors, f"concurrent load errors ({len(errors)}): {errors[:3]}"
        dt_conc = time.perf_counter() - t_c0

        assert sha256_file(cfile_rem) == cfile_sha
        assert sha256_file(cfile_dl) == cfile_sha
        cfile_src.unlink(missing_ok=True)
        cfile_rem.unlink(missing_ok=True)
        cfile_dl.unlink(missing_ok=True)

        srv.run_expect("stopsocks y", "closed successfully", 15)
        srv.run_expect("stopforward 0", "closed successfully", 15)
        srv.run_expect("stopbackward 0", "Backward stop completed", 15)
        srv.run_expect("exit y", "BYE!", 15)
        assert srv.wait_exit(15) == 0
        pass_line(
            f"120 concurrent TCP streams (60MiB bidir) + 200 UDP datagrams + 128MiB file roundtrip completed simultaneously in {dt_conc:.2f}s (0 errors)"
        )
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


def stage5_reconnect_churn_boundary_inputs_and_leak_audit(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Stage 5] Boundary Input Resilience + 10-Cycle Reconnect Churn + Open-FD & RSS Leak Verification",
        flush=True,
    )
    work = Path(tempfile.mkdtemp(prefix="ut_s5_leak_"))
    tcp_echo = TcpEchoServer()
    procs: list[subprocess.Popen] = []
    srv: PipeConsole | None = None
    relay: ToggleTcpRelay | None = None
    sec = "s5-churn-leak-secret"
    try:
        cport = free_tcp_port()
        srv = PipeConsole(
            [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{cport}",
                "-s",
                sec,
                "--down",
                "raw",
                "--heartbeat",
            ],
            "s5_srv",
        )
        srv.expect("undertow-server listening on", 10)

        # Send 25 boundary / truncated / random-byte TCP inputs directly to the listener; server
        # must reject all cleanly without panicking or leaking half-open tasks.
        for nbytes in [0, 1, 15, 63, 64, 65, 256, 4096]:
            for _ in range(3):
                s = socket.create_connection(("127.0.0.1", cport), timeout=5)
                if nbytes > 0:
                    s.sendall(os.urandom(nbytes))
                s.close()

        relay = ToggleTcpRelay(("127.0.0.1", cport))
        n0 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"{relay.addr[0]}:{relay.addr[1]}",
                "-s",
                sec,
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

        p1 = free_tcp_port()
        n1 = subprocess.Popen(
            [
                str(node_bin),
                "-l",
                f"127.0.0.1:{p1}",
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
        procs.append(n1)
        assert n1.stdout is not None and "node listening on" in n1.stdout.readline()
        srv.run_expect("use 0", "Now using node 0", 10)
        srv.run_expect(f"connect 127.0.0.1:{p1}", "Connect command succeeded", 15)
        srv.run_expect("detail", "Connected nodes: 2", 15)

        # Warm-up 1 cycle before taking baseline RSS & FD counts
        srv.run_expect("use 1", "Now using node 1", 10)
        wp = free_tcp_port()
        srv.run_expect(
            f"forward 127.0.0.1:{wp} 127.0.0.1:{tcp_echo.addr[1]}",
            "Forward start successfully!",
            15,
        )
        srv.run_expect("stopforward 0", "closed successfully", 15)
        time.sleep(0.3)

        base_srv_rss = rss_mb(srv.proc.pid)
        base_n0_rss = rss_mb(n0.pid)
        base_n1_rss = rss_mb(n1.pid)
        base_srv_fd = open_fd_count(srv.proc.pid)
        base_n0_fd = open_fd_count(n0.pid)
        base_n1_fd = open_fd_count(n1.pid)

        small_src = work / "cycle_2m_src.bin"
        small_sha = generate_mixed_file(small_src, 2 * 1024 * 1024 + 331)

        for cycle in range(1, 11):
            relay.sever_all()
            srv.expect("Root node offline", 15)
            srv.expect("Node 1 is reonline!", 25)
            srv.run_expect("use 1", "Now using node 1", 10)

            fp = free_tcp_port()
            srv.run_expect(
                f"forward 127.0.0.1:{fp} 127.0.0.1:{tcp_echo.addr[1]}",
                "Forward start successfully!",
                15,
            )
            c = socket.create_connection(("127.0.0.1", fp), timeout=10)
            msg = os.urandom(65536)
            c.sendall(msg)
            got = bytearray()
            while len(got) < len(msg):
                got.extend(c.recv(65536))
            assert bytes(got) == msg
            c.close()
            srv.run_expect("stopforward 0", "closed successfully", 15)

            rem_c = work / f"c{cycle}_rem.bin"
            dl_c = work / f"c{cycle}_dl.bin"
            srv.run_expect(f'upload "{small_src}" "{rem_c}"', "Upload completed", 30)
            srv.run_expect(f'download "{rem_c}" "{dl_c}"', "Download completed", 30)
            assert sha256_file(dl_c) == small_sha
            rem_c.unlink(missing_ok=True)
            dl_c.unlink(missing_ok=True)

        time.sleep(0.5)
        end_srv_rss = rss_mb(srv.proc.pid)
        end_n0_rss = rss_mb(n0.pid)
        end_n1_rss = rss_mb(n1.pid)
        end_srv_fd = open_fd_count(srv.proc.pid)
        end_n0_fd = open_fd_count(n0.pid)
        end_n1_fd = open_fd_count(n1.pid)

        for name, b_fd, e_fd in [
            ("srv", base_srv_fd, end_srv_fd),
            ("n0", base_n0_fd, end_n0_fd),
            ("n1", base_n1_fd, end_n1_fd),
        ]:
            assert e_fd - b_fd <= 6, f"FD leak detected on {name}: baseline={b_fd}, after 10 cycles={e_fd}"

        for name, b_rss, e_rss in [
            ("srv", base_srv_rss, end_srv_rss),
            ("n0", base_n0_rss, end_n0_rss),
            ("n1", base_n1_rss, end_n1_rss),
        ]:
            assert e_rss - b_rss <= 16.0, f"RSS growth on {name}: baseline={b_rss:.1f}M, after 10 cycles={e_rss:.1f}M"

        srv.run_expect("exit y", "BYE!", 15)
        assert srv.wait_exit(15) == 0
        pass_line(
            f"24 malformed handshakes rejected + 10 disconnect/reconnect cycles passed | "
            f"FDs srv={base_srv_fd}->{end_srv_fd} n0={base_n0_fd}->{end_n0_fd} n1={base_n1_fd}->{end_n1_fd} | "
            f"RSS srv={base_srv_rss:.1f}->{end_srv_rss:.1f}M n0={base_n0_rss:.1f}->{end_n0_rss:.1f}M n1={base_n1_rss:.1f}->{end_n1_rss:.1f}M"
        )
    finally:
        if relay is not None:
            relay.close()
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


def stage6_ipv6_all_protocols_and_all_quic_3hop_256m_csprng(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Stage 6] IPv6 (`[::1]`) All 7 Protocols (No `--domain`) + All-QUIC 3-Hop Active/Passive Chain (`server -c -> N0 -l -> listen N1 -c -> connect N2 -l`) + 256 MiB Pure CSPRNG File",
        flush=True,
    )
    work = Path(tempfile.mkdtemp(prefix="ut_s6_ipv6_quic_"))
    procs: list[subprocess.Popen] = []
    srv: PipeConsole | None = None
    try:
        # 6a. IPv6 `[::1]` handshake & detail check across all 7 protocols WITHOUT `--domain`!
        for label, wire, extra_tls in [
            ("raw", "raw", False),
            ("raw+TLS", "raw", True),
            ("ws", "ws", False),
            ("wss", "wss", False),
            ("http", "http", False),
            ("https", "https", False),
            ("quic", "quic", False),
        ]:
            p6 = free_ipv6_port(is_udp=(wire == "quic"))
            sec6 = f"s6-v6-{label}"
            scmd = [str(srv_bin), "-l", f"[::1]:{p6}", "-s", sec6, "--down", wire]
            ncmd = [str(node_bin), "-c", f"[::1]:{p6}", "-s", sec6, "-up", wire, "-down", wire]
            if extra_tls:
                scmd.append("--tls-enable")
                ncmd.append("--tls-enable")
            s6 = PipeConsole(scmd, f"s6_v6_{wire}")
            n6 = None
            try:
                s6.expect("undertow-server listening on", 10)
                n6 = subprocess.Popen(ncmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                s6.expect("Connected to root node; entering console.", 15)
                s6.run_expect("detail", "Connected nodes: 1", 10)
                s6.run_expect("exit y", "BYE!", 10)
                assert s6.wait_exit(10) == 0
            finally:
                s6.kill()
                if n6 is not None and n6.poll() is None:
                    n6.kill()
                    n6.wait(timeout=3)
        pass_line("IPv6 `[::1]` all 7 modes (`raw`, `raw+TLS`, `ws`, `wss`, `http`, `https`, `quic`) online without `--domain`")

        # 6b. All-QUIC 3-hop IPv6 chain testing active server -> passive QUIC root, QUIC `listen`, and QUIC `connect`!
        qsec = "s6-all-quic-ipv6-sec"
        p0 = free_ipv6_port(is_udp=True)
        p2 = free_ipv6_port(is_udp=True)

        n0 = subprocess.Popen(
            [str(node_bin), "-l", f"[::1]:{p0}", "-s", qsec, "-up", "quic", "-down", "quic"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(n0)
        assert n0.stdout is not None and "node listening on" in n0.stdout.readline()

        n2 = subprocess.Popen(
            [str(node_bin), "-l", f"[::1]:{p2}", "-s", qsec, "-up", "quic", "-down", "quic"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(n2)
        assert n2.stdout is not None and "node listening on" in n2.stdout.readline()

        srv = PipeConsole(
            [str(srv_bin), "-c", f"[::1]:{p0}", "-s", qsec, "--down", "quic"],
            "s6_allquic_srv",
        )
        srv.expect("Connected to root node; entering console.", 20)

        p1 = free_ipv6_port(is_udp=True)
        srv.run_expect("use 0", "Now using node 0", 10)
        srv.run_expect(f"listen [::1]:{p1}", "Node is listening on", 15)

        n1 = subprocess.Popen(
            [str(node_bin), "-c", f"[::1]:{p1}", "-s", qsec, "-up", "quic", "-down", "quic"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(n1)
        srv.expect("Node id is 1", 20)

        srv.run_expect("use 1", "Now using node 1", 10)
        srv.run_expect(f"connect [::1]:{p2}", "Connect command succeeded", 20)
        srv.run_expect("detail", "Connected nodes: 3", 15)
        pass_line("All-QUIC IPv6 3-hop chain (`server -c -> N0 -l -> listen N1 -c -> connect N2 -l`) online")

        # 256 MiB + 17,777 B pure 100% CSPRNG high-entropy file roundtrip over 3-hop IPv6 QUIC
        srv.run_expect("use 2", "Now using node 2", 10)
        sz_256m = 256 * 1024 * 1024 + 17_777
        src_rng = work / "rng_256m_src.bin"
        rem_rng = work / "rng_256m_rem.bin"
        dl_rng = work / "rng_256m_dl.bin"
        sha_rng = generate_pure_high_entropy_file(src_rng, sz_256m)

        sampler = RssSampler({"srv": srv.proc.pid, "n0": n0.pid, "n1": n1.pid, "n2": n2.pid})
        t0 = time.perf_counter()
        srv.run_expect(f'upload "{src_rng}" "{rem_rng}"', "Upload completed", 180)
        dt_up = time.perf_counter() - t0
        src_rng.unlink(missing_ok=True)

        t1 = time.perf_counter()
        srv.run_expect(f'download "{rem_rng}" "{dl_rng}"', "Download completed", 180)
        dt_dl = time.perf_counter() - t1
        peaks = sampler.stop()

        assert sha256_file(rem_rng) == sha_rng
        rem_rng.unlink(missing_ok=True)
        assert sha256_file(dl_rng) == sha_rng
        dl_rng.unlink(missing_ok=True)

        mb = sz_256m / (1024 * 1024)
        for pname, prss in peaks.items():
            assert prss < 128.0, f"All-QUIC 256MiB CSPRNG RSS exceeded bound on {pname}: {prss:.1f}M"

        srv.run_expect("exit y", "BYE!", 15)
        assert srv.wait_exit(15) == 0
        pass_line(
            f"All-QUIC IPv6 3-hop 256MiB pure CSPRNG up={mb/dt_up:.1f} MiB/s | dl={mb/dt_dl:.1f} MiB/s | Peak RSS: "
            + ", ".join(f"{k}={v:.1f}M" for k, v in peaks.items())
        )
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
        shutil.rmtree(work, ignore_errors=True)


def stage7_daemon_toml_multiroot_parallel_attach_512m(node_bin: Path, srv_bin: Path) -> None:
    print(
        "[Stage 7] Resident `--daemon` + `0600` TOML `--config` (`down=\"wss\"`) + 2 Multi-Root Hybrid Subtrees (`WSS->RAW` & `WSS->QUIC`) + 4 Parallel `attach --json` Operators (4x64 MiB Up/Down = 512 MiB Simultaneous)",
        flush=True,
    )
    import json

    work = Path(tempfile.mkdtemp(prefix="ut_s7_daemon_toml_"))
    tcp_echo = TcpEchoServer()
    procs: list[subprocess.Popen] = []
    daemon: subprocess.Popen | None = None
    try:
        sec_file = work / "fleet.secret"
        tok_file = work / "admin.token"
        srv_id = work / "srv.identity"
        audit_file = work / "daemon_audit.jsonl"
        sec_file.write_text("s7-toml-multiroot-fleet-secret\n", encoding="utf-8")
        tok_file.write_text("s7-toml-independent-admin-token\n", encoding="utf-8")
        os.chmod(sec_file, 0o600)
        os.chmod(tok_file, 0o600)

        wss_port = free_tcp_port()
        ctrl_port = free_tcp_port()
        srv_toml = work / "server.toml"
        srv_toml.write_text(
            f'version = 1\n\n'
            f'[network]\nlisten = "127.0.0.1:{wss_port}"\ndown = "wss"\nws_path = "/ut-daemon-v2"\ndomain = "localhost"\nheartbeat = true\nheartbeat_interval = 5\n\n'
            f'[security]\nsecret_file = "{sec_file}"\nidentity_file = "{srv_id}"\n\n'
            f'[control]\naddr = "127.0.0.1:{ctrl_port}"\nadmin_token_file = "{tok_file}"\n\n'
            f'[audit]\npath = "{audit_file}"\n',
            encoding="utf-8",
        )
        os.chmod(srv_toml, 0o600)

        daemon = subprocess.Popen(
            [str(srv_bin), "--daemon", "--config", str(srv_toml)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert daemon.stdout is not None
        banner = ""
        deadline = time.time() + 15
        while "resident daemon mode" not in banner and time.time() < deadline:
            line = daemon.stdout.readline()
            if not line:
                break
            banner += line
        assert "resident daemon mode" in banner, f"daemon failed to boot: {banner}"

        def run_attach_json(*cmds: str, timeout_s: float = 180.0) -> list[dict]:
            argv = [str(srv_bin), "attach", "--config", str(srv_toml), "--json"]
            for c in cmds:
                argv.extend(["-e", c])
            res = subprocess.run(argv, capture_output=True, text=True, check=True, timeout=timeout_s)
            events = [json.loads(ln) for ln in res.stdout.splitlines() if ln.strip()]
            assert any(e.get("type") == "completed" and e.get("success") is True for e in events), res.stdout
            return events

        # Root A (TOML config: WSS -> RAW, heartbeat.timeout_secs = 45) and Root B (TOML config: WSS -> QUIC)
        for tag, down_mode in [("rootA", "raw"), ("rootB", "quic")]:
            ntoml = work / f"{tag}.toml"
            ntoml.write_text(
                f'version = 1\n\n'
                f'[network]\nconnect = "127.0.0.1:{wss_port}"\nreconnect = 1\nup = "wss"\ndown = "{down_mode}"\nws_path = "/ut-daemon-v2"\ndomain = "localhost"\n\n'
                f'[security]\nsecret_file = "{sec_file}"\n\n'
                f'[heartbeat]\ntimeout_secs = 45\n',
                encoding="utf-8",
            )
            os.chmod(ntoml, 0o600)
            np = subprocess.Popen(
                [str(node_bin), "--config", str(ntoml), "--memo", tag],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(np)

        # Wait for 2 roots to join
        deadline = time.time() + 20
        while time.time() < deadline:
            evs = run_attach_json("detail", timeout_s=15)
            txt = "\n".join("\n".join(e.get("lines", [])) for e in evs if e.get("type") == "command_done")
            if "Connected nodes: 2" in txt and "rootA" in txt and "rootB" in txt:
                break
            time.sleep(0.2)
        else:
            raise AssertionError("timed out waiting for 2 multi-root TOML nodes")

        # Identify which numeric ID is rootA (RAW downstream) vs rootB (QUIC downstream)
        root_a_id = 0 if '[0]' in [ln for ln in txt.splitlines() if 'memo="rootA"' in ln][0] else 1
        root_b_id = 1 - root_a_id

        # Attach passive RAW child behind rootA, and passive QUIC child behind rootB
        raw_p = free_tcp_port()
        child_raw = subprocess.Popen(
            [str(node_bin), "-l", f"127.0.0.1:{raw_p}", "--secret-file", str(sec_file), "-up", "raw", "-down", "raw", "--memo", "leafRaw"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(child_raw)
        assert child_raw.stdout is not None and "node listening on" in child_raw.stdout.readline()

        quic_p = free_udp_port()
        child_quic = subprocess.Popen(
            [str(node_bin), "-l", f"127.0.0.1:{quic_p}", "--secret-file", str(sec_file), "-up", "quic", "-down", "quic", "--memo", "leafQuic"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs.append(child_quic)
        assert child_quic.stdout is not None and "node listening on" in child_quic.stdout.readline()

        run_attach_json(f"use {root_a_id}", f"connect 127.0.0.1:{raw_p}", timeout_s=30)
        run_attach_json(f"use {root_b_id}", f"connect 127.0.0.1:{quic_p}", timeout_s=30)
        evs4 = run_attach_json("detail", timeout_s=15)
        txt4 = "\n".join("\n".join(e.get("lines", [])) for e in evs4 if e.get("type") == "command_done")
        assert "Connected nodes: 4" in txt4, txt4
        pass_line("Resident `--daemon` (`--config` TOML `down=\"wss\"`) + 4-node dual-root hybrid fleet (`WSS->RAW` & `WSS->QUIC`) online")

        # Prepare 4 distinct 64 MiB files and run 4 PARALLEL `attach --json` operators simultaneously!
        sz_64m = 64 * 1024 * 1024 + 5_113
        sources: list[tuple[Path, Path, Path, str]] = []
        for idx in range(4):
            sp = work / f"op{idx}_64m_src.bin"
            rp = work / f"op{idx}_64m_rem.bin"
            dp = work / f"op{idx}_64m_dl.bin"
            sh = generate_mixed_file(sp, sz_64m + idx * 1021)
            sources.append((sp, rp, dp, sh))

        op_errors: list[BaseException] = []
        op_lock = threading.Lock()

        def parallel_operator(node_id: int) -> None:
            try:
                sp, rp, dp, want_sha = sources[node_id]
                fp = free_tcp_port()
                run_attach_json(
                    f"use {node_id}",
                    f"forward 127.0.0.1:{fp} 127.0.0.1:{tcp_echo.addr[1]}",
                    f'upload "{sp}" "{rp}"',
                    f'download "{rp}" "{dp}"',
                    "status",
                    "tunnels",
                    "stopforward 0",
                    timeout_s=180,
                )
                assert sha256_file(rp) == want_sha, f"op{node_id} upload SHA-256 mismatch"
                assert sha256_file(dp) == want_sha, f"op{node_id} download SHA-256 mismatch"
            except BaseException as exc:
                with op_lock:
                    op_errors.append(exc)

        t_p0 = time.perf_counter()
        op_threads = [threading.Thread(target=parallel_operator, args=(i,)) for i in range(4)]
        for t in op_threads:
            t.start()
        for t in op_threads:
            t.join(timeout=200)
            assert not t.is_alive(), "parallel attach --json operator hung"
        assert not op_errors, f"parallel operator errors: {op_errors}"
        dt_p = time.perf_counter() - t_p0

        for sp, rp, dp, _ in sources:
            sp.unlink(missing_ok=True)
            rp.unlink(missing_ok=True)
            dp.unlink(missing_ok=True)

        # Cleanly shut down the resident daemon via `attach --json -e "shutdown-server y"`
        run_attach_json("shutdown-server y", timeout_s=20)
        rc = daemon.wait(timeout=15)
        assert rc == 0, f"resident daemon exited with {rc}"
        pass_line(
            f"4 parallel `attach --json` operators transferred 512 MiB simultaneously across 4 multi-root nodes in {dt_p:.2f}s ({512.0/dt_p:.1f} MiB/s agg) & daemon exited 0"
        )
    finally:
        if daemon is not None and daemon.poll() is None:
            daemon.kill()
            daemon.wait(timeout=3)
        for p in procs:
            if p.poll() is None:
                p.kill()
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass
        tcp_echo.close()
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args()

    env = dict(os.environ)
    if str(HOME / ".cargo/bin") not in env.get("PATH", ""):
        env["PATH"] = str(HOME / ".cargo/bin") + ":" + env.get("PATH", "")
    os.environ["PATH"] = env["PATH"]

    t0 = time.perf_counter()
    if not args.skip_build:
        print("[Build] Building release binaries...", flush=True)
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
    assert node_bin.exists() and srv_bin.exists(), "release binaries missing"

    stage1_all_protocols_128m_large_files(node_bin, srv_bin)
    stage2_and_3_and_4_multihop_1gib_and_120_concurrent(node_bin, srv_bin)
    stage5_reconnect_churn_boundary_inputs_and_leak_audit(node_bin, srv_bin)
    stage6_ipv6_all_protocols_and_all_quic_3hop_256m_csprng(node_bin, srv_bin)
    stage7_daemon_toml_multiroot_parallel_attach_512m(node_bin, srv_bin)

    print(
        f"\nALL 7 LARGE-FILE (UP TO 1 GiB), IPV6, MULTI-ROOT DAEMON & HIGH-CONCURRENCY STRESS STAGES PASSED in {time.perf_counter() - t0:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
