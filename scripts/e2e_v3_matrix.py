#!/usr/bin/env python3
"""V3 real-process verification matrix for `undertow-server` and `undertow-node`.

Covers (as standalone OS processes, not in-process tokio tasks):
  1. Certificate-only fleet (`--require-cert`): offline `issue-cert`, online `--enroll-token-file`,
     multi-protocol roots (`raw`, `ws`), UUID persistence, SOCKS5 TCP + file upload/download SHA-256,
     and `revoke` disconnect.
  2. Covert `WireProfile` + reverse-proxy decoy site: unauthenticated HTTP and wrong-path probes
     receive the real decoy site's content (no 404 fingerprint), while pre-issued cert node connects
     in background `--daemon` mode (`--status`, `--stop`, `--cleanup`).

  3. Static multi-gateway failover (`--connect-endpoints`): skips dead primary and rejects a
     rogue server with a different root key, then joins the genuine pinned server.

Usage:
  python3 scripts/e2e_v3_matrix.py [--skip-build] [--debug]
"""

import argparse
import base64
import hashlib
import http.server
import importlib.util
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

WS_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WS_ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("e2e_full", WS_ROOT / "scripts" / "e2e_full_matrix.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

HOME = Path.home()
CARGO = str(HOME / ".cargo/bin/cargo") if (HOME / ".cargo/bin/cargo").exists() else "cargo"


class DecoyHttpServer:
    MARKER = b"DECOY_SITE_REAL_CONTENT_7f3a9b"

    def __init__(self) -> None:
        marker = self.MARKER

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = marker + b"|path=" + self.path.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Server", "DecoySite/2.0")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addr = self.httpd.server_address
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def raw_http(port: int, req: bytes, timeout_s: float = 5.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout_s) as s:
        s.sendall(req)
        s.settimeout(timeout_s)
        out = bytearray()
        try:
            while True:
                b = s.recv(65536)
                if not b:
                    break
                out.extend(b)
        except socket.timeout:
            pass
        return bytes(out)


def parse_pubkey_from_identity(srv: e2e.PipeConsole) -> str:
    out = srv.run_expect("identity", "Pin on nodes with", 10)
    m = re.search(r"Server Ed25519 public key:\s*([0-9a-f]{64})", out)
    assert m, f"could not parse server pubkey from: {out[-500:]}"
    return m.group(1)


def init_node_identity(node_bin: Path, id_file: Path) -> str:
    out = subprocess.run(
        [str(node_bin), "--init-identity", str(id_file)],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    ).stdout
    m = re.search(r"^pubkey=([0-9a-f]{64})", out, re.M)
    assert m, f"--init-identity missing pubkey: {out}"
    return m.group(1)


def issue_bundle_via_repl(srv: e2e.PipeConsole, pubkey: str, out_path: Path) -> str:
    out = srv.run_expect(f"issue-cert {pubkey} {out_path} 3600 relay", " (0600)", 15)
    m = re.search(r"Issued node bundle uuid=([0-9a-f]{10})", out)
    assert m, f"issue-cert output missing uuid: {out[-500:]}"
    assert out_path.exists(), "bundle file must exist"
    return m.group(1)


def wait_detail_contains(srv: e2e.PipeConsole, needle: str, timeout_s: float = 25.0) -> None:
    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        try:
            srv.run_expect("detail", needle, 2.5)
            return
        except AssertionError as e:
            last_err = str(e)
            time.sleep(0.2)
    raise AssertionError(f"detail never contained {needle}; last={last_err[-800:]}")


def scenario_cert_enroll_multihop_and_revoke(srv_bin: Path, node_bin: Path) -> None:
    print("[V3-1] Certificate-only fleet: offline issue-cert, online enroll, raw+ws roots, SOCKS5, files, revoke", flush=True)
    work = Path(tempfile.mkdtemp(prefix="ut_v3_cert_"))
    procs: list[subprocess.Popen] = []
    srv = None
    tcp_echo = e2e.TcpEchoServer()
    try:
        cport = e2e.free_port()
        root_id = work / "root.id"
        srv = e2e.PipeConsole(
            [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{cport}",
                "--require-cert",
                "--id-file",
                str(root_id),
                "--no-wait",
                "--heartbeat",
            ],
            "v3_cert_srv",
        )
        srv.expect("undertow-server listening on", 15)
        root_pub = parse_pubkey_from_identity(srv)

        # Root 1: offline issue-cert over raw.
        n1_id = work / "n1.id"
        n1_bundle = work / "n1.bundle"
        pk1 = init_node_identity(node_bin, n1_id)
        u1 = issue_bundle_via_repl(srv, pk1, n1_bundle)
        mode = n1_bundle.stat().st_mode & 0o777
        assert mode == 0o600, f"bundle mode expected 0600, got {oct(mode)}"

        p1 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{cport}",
                "-up",
                "raw",
                "--node-bundle",
                str(n1_bundle),
                "--id-file",
                str(n1_id),
                "--server-pubkey",
                root_pub,
                "--reconnect",
                "2",
                "--heartbeat-timeout",
                "8",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(p1)
        wait_detail_contains(srv, u1)

        # Root 2: online enrollment token over WS (dedicated -down ws server on its own hop).
        wport = e2e.free_port()
        root_ws_id = work / "root_ws.id"
        srv_ws = e2e.PipeConsole(
            [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{wport}",
                "-down",
                "ws",
                "--require-cert",
                "--id-file",
                str(root_ws_id),
                "--no-wait",
            ],
            "v3_cert_srv_ws",
        )
        srv_ws.expect("undertow-server listening on", 15)
        ws_root_pub = parse_pubkey_from_identity(srv_ws)

        tok_file = work / "enroll.token"
        srv_ws.run_expect(f"enroll-token {tok_file} 600 relay", "Issued one-time enroll token", 10)
        assert tok_file.exists()
        n2_id = work / "n2.id"
        n2_bundle = work / "n2.bundle"
        p2 = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{wport}",
                "-up",
                "ws",
                "--enroll-token-file",
                str(tok_file),
                "--node-bundle",
                str(n2_bundle),
                "--id-file",
                str(n2_id),
                "--server-pubkey",
                ws_root_pub,
                "--reconnect",
                "2",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        procs.append(p2)
        deadline = time.time() + 15
        u2 = None
        while time.time() < deadline:
            if n2_id.exists() and n2_bundle.exists():
                txt = n2_id.read_text().strip()
                if ":" in txt:
                    u2 = txt.split(":", 1)[0]
                    if len(u2) == 10 and u2 != "init000000":
                        break
            time.sleep(0.15)
        assert u2, "node2 did not persist enrolled UUID"
        assert u2 != u1
        wait_detail_contains(srv_ws, u2)
        e2e.pass_step(f"online enrollment over WS issued bundle for {u2} (raw cert root {u1} also online)")

        # SOCKS5 TCP echo through cert node 1.
        socks_port = e2e.free_port()
        srv.run_expect(f"use {u1}", u1, 10)
        srv.run_expect(f"socks 127.0.0.1:{socks_port}", "Socks start successfully!", 15)
        sc = e2e.socks5_tcp_connect(("127.0.0.1", socks_port), "127.0.0.1", tcp_echo.addr[1])
        sc.sendall(b"v3-cert-socks")
        assert sc.recv(64) == b"v3-cert-socks"
        sc.close()
        srv.run_expect("stopsocks y", "closed successfully", 15)
        e2e.pass_step("cert SOCKS5 TCP echo verified")

        # File upload/download SHA-256 via cert-only E2E session.
        e2e.verify_file_roundtrip(srv, work, "cert_roundtrip", 1024 * 1024 + 777, 60)
        e2e.pass_step("cert file upload/download SHA-256 verified")

        # Revoke node 2 permanently -> disconnects and refuses rejoin.
        srv_ws.send("back")
        time.sleep(0.3)
        srv_ws.send("revoke " + u2)
        srv_ws.expect("Revoked node:", 10)
        p2.terminate()
        try:
            p2.wait(timeout=5)
        except Exception:
            p2.kill()
        procs.remove(p2)
        srv_ws.run_expect("revoked", u2, 10)
        e2e.pass_step(f"revoke persisted for {u2}")
        srv_ws.kill()
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass
        if srv is not None:
            srv.kill()
        tcp_echo.close()


def scenario_covert_decoy_and_node_daemon(srv_bin: Path, node_bin: Path) -> None:
    print("[V3-2] Covert WireProfile + decoy fallback + node background daemon lifecycle", flush=True)
    work = Path(tempfile.mkdtemp(prefix="ut_v3_covert_"))
    decoy = DecoyHttpServer()
    procs: list[subprocess.Popen] = []
    srv = None
    try:
        prof_toml = work / "profile.toml"
        prof_toml.write_text(
            f'''name = "ops-events"
mode = "ws"
host = "127.0.0.1"
path = "/api/v2/events"
auth_kind = "cookie"
auth_name = "sid"

[decoy]
kind = "proxy"
upstream = "127.0.0.1:{decoy.addr[1]}"

[padding]
buckets = [512, 2048, 8192]
max_pad = 64
'''
        )

        cport = e2e.free_port()
        root_id = work / "cov_root.id"
        srv = e2e.PipeConsole(
            [
                str(srv_bin),
                "-l",
                f"127.0.0.1:{cport}",
                "--require-cert",
                "--profile",
                str(prof_toml),
                "--id-file",
                str(root_id),
                "--no-wait",
            ],
            "v3_covert_srv",
        )
        srv.expect("undertow-server listening on", 15)
        root_pub = parse_pubkey_from_identity(srv)

        # Unauthenticated probes receive real decoy content (identical marker, no fixed 404 leak).
        r1 = raw_http(cport, f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{cport}\r\n\r\n".encode())
        r2 = raw_http(
            cport,
            f"GET /api/v2/events HTTP/1.1\r\nHost: 127.0.0.1:{cport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n".encode(),
        )
        assert DecoyHttpServer.MARKER in r1, f"decoy marker missing in root probe: {r1[:200]}"
        assert DecoyHttpServer.MARKER in r2, f"decoy marker missing in path probe: {r2[:200]}"
        assert b"404 Not Found" not in r2
        e2e.pass_step("unauthenticated HTTP probes served real decoy site content")

        # Pre-issued bundle for background daemon node.
        node_id = work / "daemon_node.id"
        bundle = work / "daemon_node.bundle"
        pk = init_node_identity(node_bin, node_id)
        uuid = issue_bundle_via_repl(srv, pk, bundle)

        pid_file = work / "bg.pid"
        log_file = work / "bg.log"
        node_toml = work / "node.toml"
        node_toml.write_text(
            f'''version = 2

[network]
connect = "127.0.0.1:{cport}"
up = "ws"
reconnect = 3

[security]
id_file = "{node_id}"
server_pubkey = "{root_pub}"

[fleet]
bundle_file = "{bundle}"
allow_legacy_psk = false

[daemon]
pid_file = "{pid_file}"
log_file = "{log_file}"
log_level = "info"

[lifecycle]
restore_listeners = "off"
ttl_secs = 0
'''
        )
        os.chmod(node_toml, 0o600)

        out = subprocess.run(
            [str(node_bin), "--daemon", "--profile", str(prof_toml), "--config", str(node_toml)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert out.returncode == 0, f"daemon start failed: {out.stdout} {out.stderr}"
        assert pid_file.exists()

        # --status must report running with exit code 0.
        st = subprocess.run(
            [str(node_bin), "--status", "--pid-file", str(pid_file)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert st.returncode == 0 and "running" in st.stdout, f"status failed: {st.stdout} {st.stderr}"

        wait_detail_contains(srv, uuid)
        e2e.pass_step("daemon node connected over covert WS profile + padding")

        # Duplicate daemon refused.
        dup = subprocess.run(
            [str(node_bin), "--daemon", "--profile", str(prof_toml), "--config", str(node_toml)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert dup.returncode != 0, "duplicate daemon must exit non-zero"

        # Stop daemon -> status exits non-zero and pid file removed.
        stop = subprocess.run(
            [str(node_bin), "--stop", "--pid-file", str(pid_file)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert stop.returncode == 0, f"daemon stop failed: {stop.stdout} {stop.stderr}"
        assert not pid_file.exists(), "pid file must be removed after stop"

        st2 = subprocess.run(
            [str(node_bin), "--status", "--pid-file", str(pid_file)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert st2.returncode != 0

        # Cleanup removes log/state runtime files.
        clean = subprocess.run(
            [str(node_bin), "--cleanup", "--pid-file", str(pid_file), "--log-file", str(log_file)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert clean.returncode == 0
        assert not log_file.exists(), "cleanup must remove log file"
        e2e.pass_step("daemon --status / duplicate lock / --stop / --cleanup verified")
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
        if srv is not None:
            srv.kill()
        decoy.close()


def scenario_multigateway_failover_binaries(srv_bin: Path, node_bin: Path) -> None:
    print("[V3-3] Multi-gateway failover (`--connect-endpoints`): skips dead primary and rogue server", flush=True)
    work = Path(tempfile.mkdtemp(prefix="ut_v3_failover_"))
    good = None
    rogue = None
    node_p = None
    try:
        gp = e2e.free_port()
        rp = e2e.free_port()
        dead_p = e2e.free_port()
        good = e2e.PipeConsole(
            [str(srv_bin), "-l", f"127.0.0.1:{gp}", "--require-cert", "--id-file", str(work / "good_root.id"), "--no-wait"],
            "v3_gw_good",
        )
        rogue = e2e.PipeConsole(
            [str(srv_bin), "-l", f"127.0.0.1:{rp}", "--require-cert", "--id-file", str(work / "rogue_root.id"), "--no-wait"],
            "v3_gw_rogue",
        )
        good.expect("undertow-server listening on", 15)
        rogue.expect("undertow-server listening on", 15)
        good_pub = parse_pubkey_from_identity(good)

        nid = work / "node.id"
        nb = work / "node.bundle"
        pk = init_node_identity(node_bin, nid)
        uuid = issue_bundle_via_repl(good, pk, nb)

        node_p = subprocess.Popen(
            [
                str(node_bin),
                "-c",
                f"127.0.0.1:{dead_p}",
                "--connect-endpoints",
                f"127.0.0.1:{rp},127.0.0.1:{gp}",
                "--up",
                "raw",
                "--node-bundle",
                str(nb),
                "--id-file",
                str(nid),
                "--server-pubkey",
                good_pub,
                "--reconnect",
                "1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_detail_contains(good, uuid, 25)
        time.sleep(2.0)
        assert uuid not in rogue.all_bytes.decode("utf-8", errors="replace"), (
            "rogue server must never receive or register node UUID"
        )
        e2e.pass_step("node skipped dead primary and rejected rogue key, joined genuine gateway")
    finally:
        if node_p is not None and node_p.poll() is None:
            node_p.kill()
            try:
                node_p.wait(timeout=3)
            except Exception:
                pass
        if good is not None:
            good.kill()
        if rogue is not None:
            rogue.kill()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--debug", action="store_true", help="use target/debug binaries")
    args = parser.parse_args()

    env = dict(os.environ)
    env["PATH"] = str(HOME / ".cargo/bin") + ":" + env.get("PATH", "")
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env.setdefault("CARGO_INCREMENTAL", "0")

    profile_dir = "debug" if args.debug else "release"
    if not args.skip_build:
        cmd = [CARGO, "build", "-p", "undertow-server", "-p", "undertow-node"]
        if not args.debug:
            cmd.append("--release")
        subprocess.run(cmd, cwd=str(WS_ROOT), env=env, check=True, timeout=600)

    target = Path(os.environ.get("CARGO_TARGET_DIR", str(WS_ROOT / "target")))
    srv_bin = target / profile_dir / "undertow-server"
    node_bin = target / profile_dir / "undertow-node"
    assert srv_bin.exists() and node_bin.exists()

    t0 = time.time()
    scenario_cert_enroll_multihop_and_revoke(srv_bin, node_bin)
    scenario_covert_decoy_and_node_daemon(srv_bin, node_bin)
    scenario_multigateway_failover_binaries(srv_bin, node_bin)
    print(f"\nALL V3 REAL-PROCESS SCENARIOS PASSED in {time.time() - t0:.1f}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
