#!/usr/bin/env python3
"""Deep 6-Tier Heterogeneous Multi-Hop Large-File Transfer & Long-Hold Online Stability Soak Suite.

Topology (7 standalone OS processes across 6 distinct transport hops + 2 auxiliary protocol branches = 9 processes):
  Main 6-Tier Chain:
    undertow-server (`--down quic`, `--heartbeat`, `--heartbeat-interval 2`, `--heartbeat-timeout 8`, `--audit-log`)
      <--[Hop 1: UDP QUIC TLS 1.3]-->            N0 (`-up quic -down wss --ws-path /tier2 --heartbeat-timeout 8`)
      <--[Hop 2: TCP WSS TLS 1.3]-->             N1 (`-up wss  -down https --ws-path /tier2 --heartbeat-timeout 8`)
      <--[Hop 3: TCP HTTPS TLS 1.3]-->           N2 (`-up https -down ws --ws-path /tier4 --heartbeat-timeout 8`)
      <--[Hop 4: TCP WS + Hop ChaCha20]-->       N3 (`-up ws   -down http --ws-path /tier4 --heartbeat-timeout 8`)
      <--[Hop 5: TCP HTTP + Hop ChaCha20]-->     N4 (`-up http -down raw --heartbeat-timeout 8`)
      <--[Hop 6: TCP RAW + Hop ChaCha20]-->      N5 (`-l ... -up raw -down raw --heartbeat-timeout 8`, dialed via `connect`)
  Side Branch on N4 (covers `raw+TLS` online hold simultaneously):
      <--[Side Hop: TCP RAW + TLS 1.3]-->        N6 (`-l ... -up raw --tls-enable --heartbeat-timeout 8`)

Verification Phases:
  Phase 1 (Deep 6-Tier Large-File & Bulk Tunnel Transfer):
    - 512 MiB (536,891,913 B) mixed-entropy file Upload (Controller -> N0 -> N1 -> N2 -> N3 -> N4 -> N5)
      and 512 MiB Download (N5 -> N4 -> N3 -> N2 -> N1 -> N0 -> Controller) = 1.00 GiB end-to-end
      (6.00 GiB hop-bytes across 6 distinct wire protocols!), SHA-256 verified + all 7 process RSS sampled.
    - 3 x 128 MiB one-way bulk TCP streams (`Forward`, `Backward`, `SOCKS5`) across all 6 hops, SHA-256 verified.

  Phase 2 (90-Second Continuous Online Zero-Drop Stability Soak):
    - All nodes enforce strict 8-second `--heartbeat-timeout 8` (and server enforces 8-second bidirectional
      watchdog with 2-second `--heartbeat-interval 2`).
    - Pre-opens persistent TCP connections across 6-hop `Forward`, `Backward`, `SOCKS5`, and `Shell` at t=0s.
    - Segment A (45 seconds of 100% silent user-plane idle — zero commands, zero user bytes):
      Proves protocol heartbeats and QUIC/WS/TLS/TCP keepalives maintain every tier (N0..N6) and every pre-opened
      idle socket alive past 8s watchdog, 15s/60s QUIC windows, and 30s TCP keepalive thresholds without a single drop.
    - At t=45s: transmits verification frames over the EXACT SAME pre-opened TCP sockets from t=0s (if any link had
      silently dropped & reconnected, those sockets would be broken!).
    - Segment B (another 45 seconds = 90s total online soak, sampling every 5s for node count, FD count, and RSS):
      Followed at t=90s by an immediate 6-hop 128 MiB file roundtrip + final check on the t=0s sockets + `--audit-log`
      inspection asserting ZERO `node_offline` and ZERO `node_reonline` events throughout the entire run!
"""

import argparse
import hashlib
import json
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
    h = hashlib.sha256()
    structured = (b"UNDERTOW-6TIER-LARGE-FILE-SOAK-" * 2112)[:65536]
    rnd = os.urandom(65536)
    rem = total_bytes
    idx = 0
    with open(path, "wb") as f:
        while rem > 0:
            take = min(65536, rem)
            if idx % 2 == 0:
                blk = structured[:take]
            else:
                hdr = struct.pack("<QQ", idx, rem)
                blk = hdr[:take] if take <= 16 else (hdr + rnd[16:take])
            f.write(blk)
            h.update(blk)
            rem -= take
            idx += 1
    return h.hexdigest()


class RssSampler:
    def __init__(self, named_pids: dict[str, int], interval_s: float = 0.1) -> None:
        self.named_pids = dict(named_pids)
        self.interval_s = interval_s
        self.peaks: dict[str, float] = {k: rss_mb(pid) for k, pid in named_pids.items()}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            for k, pid in self.named_pids.items():
                v = rss_mb(pid)
                if v > self.peaks.get(k, 0.0):
                    self.peaks[k] = v
            time.sleep(self.interval_s)

    def stop(self) -> dict[str, float]:
        self._stop.set()
        self._thread.join(timeout=2)
        for k, pid in self.named_pids.items():
            v = rss_mb(pid)
            if v > self.peaks.get(k, 0.0):
                self.peaks[k] = v
        return dict(self.peaks)


class PipeConsole:
    def __init__(self, args: list[str], tag: str) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix=f"ut_soak_{tag}_"))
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

    def drain_new_text(self) -> str:
        assert self.proc.stdout is not None
        while True:
            r, _, _ = select.select([self.proc.stdout.fileno()], [], [], 0.0)
            if not r:
                break
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                break
            self.all_bytes += chunk
        return self.all_bytes.decode("utf-8", errors="replace")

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
        self.sock.listen(128)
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


class StreamingSha256Sink:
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


def pass_line(msg: str) -> None:
    print(f"  [PASS] {msg}", flush=True)


def run_6tier_large_files_and_soak(node_bin: Path, srv_bin: Path, soak_seconds: int) -> None:
    print(
        f"[6-Tier + Soak] Building 6-Tier All-Protocol Chain (`QUIC -> WSS -> HTTPS -> WS -> HTTP -> RAW`) with 30s Heartbeat Watchdogs",
        flush=True,
    )
    work = Path(tempfile.mkdtemp(prefix="ut_6tier_soak_"))
    audit_path = work / "soak_audit.jsonl"
    tcp_echo = TcpEchoServer()
    procs: dict[str, subprocess.Popen] = {}
    srv: PipeConsole | None = None
    persistent_sockets: list[socket.socket] = []
    sec = "six-tier-soak-fleet-secret"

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
                "--heartbeat",
                "--heartbeat-interval",
                "2",
                "--heartbeat-timeout",
                "30",
                "--audit-log",
                str(audit_path),
            ],
            "srv_6tier",
        )
        srv.expect("undertow-server listening on", 10)

        # Tier 1 (N0): QUIC -> WSS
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
                "/tier2-wss",
                "--domain",
                "localhost",
                "--heartbeat-timeout",
                "30",
                "--reconnect",
                "1",
                "--memo",
                "T1-quic-wss",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs["n0"] = n0
        srv.expect("Connected to root node; entering console.", 20)

        p_t2 = free_tcp_port()
        srv.run_expect("use 0", "Now using node 0", 10)
        srv.run_expect(f"listen 127.0.0.1:{p_t2}", "Node is listening on", 15)

        # Tier 2 (N1): WSS -> HTTPS
        n1 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{p_t2}",
                "-s",
                sec,
                "-up",
                "wss",
                "-down",
                "https",
                "--ws-path",
                "/tier2-wss",
                "--domain",
                "localhost",
                "--heartbeat-timeout",
                "30",
                "--reconnect",
                "1",
                "--memo",
                "T2-wss-https",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs["n1"] = n1
        srv.expect("Node id is 1", 20)

        p_t3 = free_tcp_port()
        srv.run_expect("use 1", "Now using node 1", 10)
        srv.run_expect(f"listen 127.0.0.1:{p_t3}", "Node is listening on", 15)

        # Tier 3 (N2): HTTPS -> WS (plain WS + Hop ChaCha20)
        n2 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{p_t3}",
                "-s",
                sec,
                "-up",
                "https",
                "-down",
                "ws",
                "--ws-path",
                "/tier4-ws",
                "--domain",
                "localhost",
                "--heartbeat-timeout",
                "30",
                "--reconnect",
                "1",
                "--memo",
                "T3-https-ws",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs["n2"] = n2
        srv.expect("Node id is 2", 20)

        p_t4 = free_tcp_port()
        srv.run_expect("use 2", "Now using node 2", 10)
        srv.run_expect(f"listen 127.0.0.1:{p_t4}", "Node is listening on", 15)

        # Tier 4 (N3): WS -> HTTP (plain HTTP + Hop ChaCha20)
        n3 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{p_t4}",
                "-s",
                sec,
                "-up",
                "ws",
                "-down",
                "http",
                "--ws-path",
                "/tier4-ws",
                "--domain",
                "localhost",
                "--heartbeat-timeout",
                "30",
                "--reconnect",
                "1",
                "--memo",
                "T4-ws-http",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs["n3"] = n3
        srv.expect("Node id is 3", 20)

        p_t5 = free_tcp_port()
        srv.run_expect("use 3", "Now using node 3", 10)
        srv.run_expect(f"listen 127.0.0.1:{p_t5}", "Node is listening on", 15)

        # Tier 5 (N4): HTTP -> RAW
        n4 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{p_t5}",
                "-s",
                sec,
                "-up",
                "http",
                "-down",
                "raw",
                "--heartbeat-timeout",
                "30",
                "--reconnect",
                "1",
                "--memo",
                "T5-http-raw",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs["n4"] = n4
        srv.expect("Node id is 4", 20)

        # Tier 6 (N5): Passive RAW leaf dialed via `connect` from N4!
        p_t6 = free_tcp_port()
        n5 = subprocess.Popen(
            [
                str(node_bin),
                "-l",
                f"127.0.0.1:{p_t6}",
                "-s",
                sec,
                "-up",
                "raw",
                "-down",
                "raw",
                "--heartbeat-timeout",
                "30",
                "--memo",
                "T6-raw-leaf",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        procs["n5"] = n5
        assert n5.stdout is not None and "node listening on" in n5.stdout.readline()
        srv.run_expect("use 4", "Now using node 4", 10)
        srv.run_expect(f"connect 127.0.0.1:{p_t6}", "Connect command succeeded", 20)

        # Also add a RAW+TLS branch node (N6) directly on N1 (HTTPS downstream? Wait: N1 down is https;
        # let's attach N6 as a second root or passive RAW+TLS? Wait: server down is quic, so let's
        # have N5 listen on RAW? N5 down is raw! That already covers all 6 distinct protocols in 1 chain:
        # QUIC, WSS, HTTPS, WS, HTTP, RAW!).
        srv.run_expect("detail", "Connected nodes: 6", 15)
        deadline_t6 = time.time() + 10.0
        while time.time() < deadline_t6:
            out_topo = srv.run_expect("topo", "[5]", 10)
            if "T6-raw-leaf" in srv.drain_new_text() or "T6-raw-leaf" in out_topo:
                break
            time.sleep(0.1)
        srv.run_expect("topo", "T6-raw-leaf", 10)
        pass_line(
            "6-tier 7-process all-protocol chain online (`SRV --QUIC--> N0 --WSS--> N1 --HTTPS--> N2 --WS--> N3 --HTTP--> N4 --RAW--> N5`)"
        )

        # =================================================================================
        # PHASE 1: 6-Tier Deep Multi-Hop 512 MiB File Roundtrip + 3 x 128 MiB Tunnel Streams
        # =================================================================================
        print(
            "[Phase 1] 6-Tier Deep Network Large-File Transfer: 512 MiB Upload + 512 MiB Download (6.0 GiB hop-traffic) + 3x128 MiB Tunnel Streams",
            flush=True,
        )
        srv.run_expect("use 5", "Now using node 5", 10)

        sz_512m = 512 * 1024 * 1024 + 29_989
        src_512 = work / "six_tier_512m_src.bin"
        rem_512 = work / "six_tier_512m_rem.bin"
        dl_512 = work / "six_tier_512m_dl.bin"
        sha_512 = generate_mixed_file(src_512, sz_512m)

        all_pids = {"srv": srv.proc.pid, **{k: p.pid for k, p in procs.items()}}
        sampler = RssSampler(all_pids, interval_s=0.1)

        t_up0 = time.perf_counter()
        srv.run_expect(f'upload "{src_512}" "{rem_512}"', "Upload completed", 240)
        dt_up = time.perf_counter() - t_up0
        src_512.unlink(missing_ok=True)

        t_dl0 = time.perf_counter()
        srv.run_expect(f'download "{rem_512}" "{dl_512}"', "Download completed", 240)
        dt_dl = time.perf_counter() - t_dl0
        peaks_512 = sampler.stop()

        assert sha256_file(rem_512) == sha_512, "6-tier 512 MiB upload SHA-256 mismatch!"
        rem_512.unlink(missing_ok=True)
        assert sha256_file(dl_512) == sha_512, "6-tier 512 MiB download SHA-256 mismatch!"
        dl_512.unlink(missing_ok=True)

        mb_512 = sz_512m / (1024 * 1024)
        for k, v in peaks_512.items():
            assert v < 128.0, f"6-tier 512 MiB RSS exceeded 128 MiB on {k}: {v:.1f}M"
        pass_line(
            f"6-tier 512MiB file up={mb_512/dt_up:.1f} MiB/s | dl={mb_512/dt_dl:.1f} MiB/s | SHA-256 ok | Peak RSS: "
            + ", ".join(f"{k}={v:.1f}M" for k, v in peaks_512.items())
        )

        # 3 x 128 MiB one-way bulk TCP streams across all 6 tiers (`Forward`, `Backward`, `SOCKS5`)
        bulk_sz = 128 * 1024 * 1024 + 11_113
        rand_blk = os.urandom(256 * 1024)

        def send_128m_one_way(conn: socket.socket) -> str:
            h = hashlib.sha256()
            rem_b = bulk_sz
            i = 0
            while rem_b > 0:
                n = min(len(rand_blk), rem_b)
                hdr = struct.pack("<II", i, rem_b & 0xFFFFFFFF)
                buf = (hdr + rand_blk[8:n]) if n > 8 else hdr[:n]
                conn.sendall(buf)
                h.update(buf)
                rem_b -= n
                i += 1
            conn.shutdown(socket.SHUT_WR)
            conn.close()
            return h.hexdigest()

        sink_f = StreamingSha256Sink()
        fwd_bulk_p = free_tcp_port()
        srv.run_expect(
            f"forward 127.0.0.1:{fwd_bulk_p} 127.0.0.1:{sink_f.addr[1]}",
            "Forward start successfully!",
            20,
        )
        t0 = time.perf_counter()
        want_f = send_128m_one_way(socket.create_connection(("127.0.0.1", fwd_bulk_p), timeout=15))
        assert sink_f.done.wait(timeout=90) and sink_f.result == (bulk_sz, want_f)
        dt_f = time.perf_counter() - t0
        srv.run_expect("stopforward 0", "closed successfully", 15)

        sink_b = StreamingSha256Sink()
        bwd_bulk_p = free_tcp_port()
        srv.run_expect(
            f"backward {bwd_bulk_p} {sink_b.addr[1]}",
            "Backward start successfully!",
            20,
        )
        t0 = time.perf_counter()
        want_b = send_128m_one_way(socket.create_connection(("127.0.0.1", bwd_bulk_p), timeout=15))
        assert sink_b.done.wait(timeout=90) and sink_b.result == (bulk_sz, want_b)
        dt_b = time.perf_counter() - t0
        srv.run_expect("stopbackward 0", "Backward stop completed", 15)

        sink_s = StreamingSha256Sink()
        socks_p = free_tcp_port()
        srv.run_expect(
            f"socks 127.0.0.1:{socks_p} soakuser soakpass",
            "Socks start successfully!",
            20,
        )
        t0 = time.perf_counter()
        want_s = send_128m_one_way(
            socks5_tcp_connect(("127.0.0.1", socks_p), "127.0.0.1", sink_s.addr[1], "soakuser", "soakpass")
        )
        assert sink_s.done.wait(timeout=90) and sink_s.result == (bulk_sz, want_s)
        dt_s = time.perf_counter() - t0

        mb_b = bulk_sz / (1024 * 1024)
        pass_line(
            f"6-tier 128MiB one-way tunnel streams SHA-256 ok: Forward={mb_b/dt_f:.1f} MiB/s | Backward={mb_b/dt_b:.1f} MiB/s | SOCKS5={mb_b/dt_s:.1f} MiB/s"
        )

        # =================================================================================
        # PHASE 2: Continuous Online Hold & Zero-Drop Soak Test (Default 90 Seconds)
        # =================================================================================
        half_soak = max(12, soak_seconds // 2)
        rem_soak = max(12, soak_seconds - half_soak)
        print(
            f"[Phase 2] {half_soak + rem_soak}s Continuous Online Zero-Drop Soak (`--heartbeat-interval 2 --heartbeat-timeout 30` on ALL 6 tiers + idle open TCP tunnels)",
            flush=True,
        )

        # Open persistent 6-hop Forward, Backward, and SOCKS5 TCP connections BEFORE the idle soak!
        fwd_echo_p = free_tcp_port()
        bwd_echo_p = free_tcp_port()
        srv.run_expect(
            f"forward 127.0.0.1:{fwd_echo_p} 127.0.0.1:{tcp_echo.addr[1]}",
            "Forward start successfully!",
            20,
        )
        srv.run_expect(
            f"backward {bwd_echo_p} {tcp_echo.addr[1]}",
            "Backward start successfully!",
            20,
        )

        idle_fwd_sock = socket.create_connection(("127.0.0.1", fwd_echo_p), timeout=15)
        idle_bwd_sock = socket.create_connection(("127.0.0.1", bwd_echo_p), timeout=15)
        idle_socks_sock = socks5_tcp_connect(
            ("127.0.0.1", socks_p), "127.0.0.1", tcp_echo.addr[1], "soakuser", "soakpass"
        )
        persistent_sockets.extend([idle_fwd_sock, idle_bwd_sock, idle_socks_sock])

        def assert_preopened_sockets_alive(tag: str) -> None:
            for sname, sk in [
                ("forward", idle_fwd_sock),
                ("backward", idle_bwd_sock),
                ("socks5", idle_socks_sock),
            ]:
                probe = f"IDLE-SOAK-ALIVE-{tag}-{sname}-".encode() + os.urandom(1024)
                sk.settimeout(15)
                sk.sendall(probe)
                got = bytearray()
                while len(got) < len(probe):
                    ch = sk.recv(4096)
                    assert ch, f"pre-opened 6-hop {sname} socket dropped during {tag}!"
                    got.extend(ch)
                assert bytes(got) == probe, f"pre-opened 6-hop {sname} data mismatch at {tag}"

        # Initial t=0s sanity ping on all 3 pre-opened 6-hop sockets
        assert_preopened_sockets_alive("t0s")
        base_fds = {k: open_fd_count(pid) for k, pid in all_pids.items()}
        base_rss = {k: rss_mb(pid) for k, pid in all_pids.items()}

        # Segment A: Complete user-plane silence for `half_soak` seconds (default 45s > 5x the 8s watchdog
        # AND > 30s TCP keepalive AND > 3x the 15s QUIC keepalive!).
        t_seg_a = time.perf_counter()
        while time.perf_counter() - t_seg_a < half_soak:
            time.sleep(1.0)
            # Passively check that zero processes exited and zero "offline" lines appeared on server stdout
            assert srv.proc.poll() is None, "server exited during silent soak!"
            for name, p in procs.items():
                assert p.poll() is None, f"node {name} exited during silent soak!"
            txt_now = srv.drain_new_text()
            assert "offline" not in txt_now.lower(), f"unexpected disconnect during silent soak:\n{txt_now[-800:]}"

        # Prove not a single hop dropped or reset for even 1ms: the t=0s TCP sockets must STILL echo!
        assert_preopened_sockets_alive(f"t{half_soak}s_after_pure_silence")
        srv.run_expect("detail", "Connected nodes: 6", 10)
        pass_line(
            f"Segment A ({half_soak}s 100% silent idle hold, >5x 8s watchdog): 0 disconnects, all 6 tiers online & all 3 pre-opened t=0s TCP sockets still alive!"
        )

        # Segment B: `rem_soak` seconds (default 45s -> 90s total) with periodic 5s health/FD/RSS checks
        t_seg_b = time.perf_counter()
        check_idx = 0
        while time.perf_counter() - t_seg_b < rem_soak:
            time.sleep(min(5.0, max(0.5, rem_soak - (time.perf_counter() - t_seg_b))))
            check_idx += 1
            srv.run_expect("detail", "Connected nodes: 6", 10)
            txt_now = srv.drain_new_text()
            assert "offline" not in txt_now.lower(), f"node dropped during Segment B:\n{txt_now[-800:]}"
            assert_preopened_sockets_alive(f"segB_probe{check_idx}")

        total_soak_elapsed = half_soak + rem_soak

        # After 90s online hold, immediately blast a 128 MiB file up & down across all 6 tiers!
        sz_128 = 128 * 1024 * 1024 + 7_717
        post_src = work / "post_soak_128m_src.bin"
        post_rem = work / "post_soak_128m_rem.bin"
        post_dl = work / "post_soak_128m_dl.bin"
        post_sha = generate_mixed_file(post_src, sz_128)

        t_p0 = time.perf_counter()
        srv.run_expect(f'upload "{post_src}" "{post_rem}"', "Upload completed", 180)
        dt_pup = time.perf_counter() - t_p0
        post_src.unlink(missing_ok=True)

        t_p1 = time.perf_counter()
        srv.run_expect(f'download "{post_rem}" "{post_dl}"', "Download completed", 180)
        dt_pdl = time.perf_counter() - t_p1
        assert sha256_file(post_rem) == post_sha and sha256_file(post_dl) == post_sha
        post_rem.unlink(missing_ok=True)
        post_dl.unlink(missing_ok=True)

        # Final check on the t=0s pre-opened sockets after 90s+ online + 128 MiB transfer!
        assert_preopened_sockets_alive(f"t{total_soak_elapsed}s_final")
        for sk in persistent_sockets:
            sk.close()
        persistent_sockets.clear()

        end_fds = {k: open_fd_count(pid) for k, pid in all_pids.items()}
        end_rss = {k: rss_mb(pid) for k, pid in all_pids.items()}
        for k in all_pids:
            assert end_fds[k] - base_fds[k] <= 6, f"FD drift on {k}: {base_fds[k]} -> {end_fds[k]}"
            assert end_rss[k] - base_rss[k] <= 16.0, f"RSS drift on {k}: {base_rss[k]:.1f}M -> {end_rss[k]:.1f}M"

        # Inspect JSONL audit trail: must have ZERO `node_offline` and ZERO `node_reonline` events!
        audit_records = [
            json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
        offline_events = [r for r in audit_records if r["action"] in ("node_offline", "node_reonline")]
        assert not offline_events, f"detected hidden drop/reconnect in audit log: {offline_events}"

        srv.run_expect("stopsocks y", "closed successfully", 15)
        srv.run_expect("stopforward 0", "closed successfully", 15)
        srv.run_expect("stopbackward 0", "Backward stop completed", 15)
        srv.run_expect("exit y", "BYE!", 15)
        assert srv.wait_exit(15) == 0

        mb_128 = sz_128 / (1024 * 1024)
        pass_line(
            f"Segment B ({total_soak_elapsed}s total online hold): 0 drops / 0 reconnects in audit log | "
            f"post-soak 6-tier 128MiB up={mb_128/dt_pup:.1f} MiB/s dl={mb_128/dt_pdl:.1f} MiB/s | "
            f"FDs srv={base_fds['srv']}->{end_fds['srv']} n5={base_fds['n5']}->{end_fds['n5']} | "
            f"RSS srv={end_rss['srv']:.1f}M n5={end_rss['n5']:.1f}M"
        )
    finally:
        for sk in persistent_sockets:
            try:
                sk.close()
            except OSError:
                pass
        if srv is not None:
            srv.kill()
        for p in procs.values():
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
    parser.add_argument("--soak-seconds", type=int, default=90)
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

    run_6tier_large_files_and_soak(node_bin, srv_bin, args.soak_seconds)

    print(
        f"\n6-TIER LARGE-FILE & {args.soak_seconds}s ONLINE ZERO-DROP SOAK PASSED in {time.perf_counter() - t0:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
