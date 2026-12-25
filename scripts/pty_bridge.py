#!/usr/bin/env python3
"""Minimal PTY bridge for driving interactive terminal binaries (`undertow-server`) in TTY tests.

Usage: pty_bridge.py <binary> [args...]
"""

import fcntl
import os
import pty
import re
import signal
import struct
import sys
import termios
import threading
import time

ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]"
)


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def squash_ws(s: str) -> str:
    return re.sub(r"\s+", "", s)


def main() -> None:
    if len(sys.argv) < 2:
        sys.stderr.write("usage: pty_bridge.py <binary> [args...]\n")
        sys.exit(2)

    args = sys.argv[1:]
    pid, master_fd = pty.fork()
    if pid == 0:
        env = dict(os.environ)
        env["TERM"] = "xterm-256color"
        os.execvpe(args[0], args, env)
        os._exit(127)

    try:
        fcntl.ioctl(
            master_fd,
            termios.TIOCSWINSZ,
            struct.pack("HHHH", 50, 200, 0, 0),
        )
    except OSError:
        pass

    state = {"raw": "", "eof": False, "cursor": 0, "mark": 0}
    cond = threading.Condition()
    stop_reader = threading.Event()

    def reader_loop() -> None:
        while not stop_reader.is_set():
            try:
                data = os.read(master_fd, 65536)
            except OSError:
                data = b""
            if not data:
                with cond:
                    state["eof"] = True
                    cond.notify_all()
                return
            with cond:
                state["raw"] += data.decode("utf-8", errors="replace")
                cond.notify_all()

    t = threading.Thread(target=reader_loop, daemon=True)
    t.start()

    def reply(line: str) -> None:
        os.write(1, (line + "\n").encode("utf-8", errors="replace"))

    def clean_text() -> str:
        with cond:
            return strip_ansi(state["raw"])

    def cleanup() -> None:
        stop_reader.set()
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass

    exit_code = 0
    try:
        reply(f"READY {pid}")
        in_stream = sys.stdin
        while True:
            line = in_stream.readline()
            if not line:
                break
            line = line.rstrip("\n")
            if not line:
                reply("OK")
                continue
            parts = line.split(" ", 2)
            cmd = parts[0]
            if cmd == "SEND":
                text = line[len("SEND "):] if line.startswith("SEND ") else ""
                try:
                    os.write(master_fd, text.encode("utf-8") + b"\r")
                except OSError:
                    pass
                reply("OK")
            elif cmd == "MARK":
                clean = clean_text()
                state["cursor"] = len(clean)
                state["mark"] = len(clean)
                reply("OK")
            elif cmd == "SINCE":
                clean = clean_text()
                seg = clean[state["mark"]:].replace("\r", " ").replace("\n", " ")
                if len(seg) > 16000:
                    seg = seg[-16000:]
                reply("SINCE " + seg)
            elif cmd == "DRAIN":
                secs = float(parts[1]) if len(parts) > 1 else 0.2
                time.sleep(max(0.0, secs))
                reply("OK")
            elif cmd == "ALIVE":
                try:
                    alive = os.waitpid(pid, os.WNOHANG)[0] == 0
                except ChildProcessError:
                    alive = False
                reply("YES" if alive else "NO")
            elif cmd == "EXPECT":
                secs = float(parts[1]) if len(parts) >= 3 else 10.0
                needle = parts[2] if len(parts) >= 3 else ""
                anchored = needle.startswith("\\n")
                if anchored:
                    needle = "\n" + needle[2:]
                deadline = time.monotonic() + secs
                matched = False
                sq_needle = "" if anchored else squash_ws(needle)
                while True:
                    clean = clean_text()
                    start = min(state["cursor"], len(clean))
                    sub = clean[start:]
                    idx = sub.find(needle)
                    if idx >= 0:
                        state["cursor"] = start + idx + len(needle)
                        matched = True
                        break
                    if sq_needle:
                        sq_chars = []
                        orig_pos = []
                        for off, ch in enumerate(sub):
                            if not ch.isspace():
                                sq_chars.append(ch)
                                orig_pos.append(start + off)
                        sq_sub = "".join(sq_chars)
                        sidx = sq_sub.find(sq_needle)
                        if sidx >= 0:
                            end_orig = orig_pos[min(len(orig_pos) - 1, sidx + len(sq_needle) - 1)]
                            state["cursor"] = end_orig + 1
                            matched = True
                            break
                    with cond:
                        if state["eof"]:
                            break
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        cond.wait(timeout=min(0.05, remaining))
                    if time.monotonic() >= deadline:
                        break
                if matched:
                    reply("OK")
                else:
                    clean = clean_text()
                    tail = clean[-2000:].replace("\n", " | ").replace("\r", " ")
                    reply("TIMEOUT " + tail)
            elif cmd == "QUIT":
                reply("OK")
                break
            else:
                reply("OK")
    except Exception as exc:
        sys.stderr.write(f"bridge error: {exc}\n")
        exit_code = 1
    finally:
        cleanup()
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
