#!/usr/bin/env python3
"""Package the Undertow client (undertow-node) as a SINGLE self-contained executable archive.

Hard guarantees enforced by this script:
1. The resulting archive contains EXACTLY ONE entry: `undertow-node` (or `undertow-node.exe`).
   No server binary, no helper executables, no scripts, no DLLs/dylibs, no docs/README files.
2. Only `undertow-node` is built when this script invokes cargo (`-p undertow-node`).
3. For musl ELF binaries, verifies zero `PT_INTERP` and zero `PT_DYNAMIC` program headers
   (no dynamic loader or libc runtime dependency required on target machines).
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zipfile

WS = Path(__file__).resolve().parent.parent
HOME = Path.home()
CARGO = str(HOME / ".cargo/bin/cargo") if (HOME / ".cargo/bin/cargo").exists() else "cargo"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Package single-binary undertow client")
    p.add_argument("--target", default=None, help="Rust target triple (optional)")
    p.add_argument("--binary", default=None, help="Path to prebuilt client binary (skips cargo)")
    p.add_argument("--out-dir", default=str(WS / "dist" / "client"), help="Output directory")
    p.add_argument("--format", choices=["tar.gz", "zip"], default=None, help="Archive format")
    p.add_argument("--expect-static", action="store_true", help="Require static ELF (no INTERP/DYNAMIC)")
    p.add_argument("--verify-only", default=None, help="Verify an existing archive and exit")
    return p.parse_args()


def archive_member_name(fmt: str, target: str | None, binary: Path) -> str:
    if fmt == "zip" or (target and "windows" in target) or binary.suffix.lower() == ".exe":
        return "undertow-node.exe"
    return "undertow-node"


def verify_archive(archive: Path, expected_name: str | None = None) -> None:
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive, "r") as zf:
            names = zf.namelist()
            infos = zf.infolist()
    else:
        with tarfile.open(archive, "r:gz") as tf:
            infos = tf.getmembers()
            names = [m.name for m in infos]

    if len(names) != 1:
        raise SystemExit(f"FAIL: client archive must contain EXACTLY 1 file, got {names!r}")

    name = names[0]
    if "/" in name or "\\" in name or name in ("undertow-server", "undertow-server.exe"):
        raise SystemExit(f"FAIL: unexpected archive member path {name!r} (expected bare client binary)")

    for info in infos:
        is_dir = info.is_dir() if hasattr(info, "is_dir") else False
        if is_dir:
            raise SystemExit(f"FAIL: archive contains directory entry {name!r}")

    if expected_name and name != expected_name:
        raise SystemExit(f"FAIL: expected member {expected_name!r}, found {name!r}")

    print(f"OK: {archive} contains exactly 1 file: {name} ({archive.stat().st_size} bytes)")


def verify_elf_static(binary: Path) -> None:
    data = binary.read_bytes()[:65536]
    if data[:4] != b"\x7fELF":
        raise SystemExit(f"FAIL: {binary} is not an ELF binary (expected musl static ELF)")
    ei_class = data[4]
    if ei_class != 2:  # ELFCLASS64 only needed for supported musl targets
        raise SystemExit("FAIL: expected 64-bit ELF")
    endian = "<" if data[5] == 1 else ">"
    e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 54)
    if e_phoff + e_phentsize * e_phnum > len(data):
        raise SystemExit("FAIL: ELF program header table out of bounds")

    forbidden = {2: "PT_DYNAMIC", 3: "PT_INTERP"}
    for i in range(e_phnum):
        p_type = struct.unpack_from(endian + "I", data, e_phoff + i * e_phentsize)[0]
        if p_type in forbidden:
            raise SystemExit(
                f"FAIL: musl client binary contains {forbidden[p_type]} program header; not fully static"
            )
    print(f"OK: {binary.name} is fully static ELF (no PT_INTERP, no PT_DYNAMIC)")


def main() -> None:
    args = parse_args()

    if args.verify_only:
        verify_archive(Path(args.verify_only))
        return

    fmt = args.format
    if fmt is None:
        fmt = "zip" if (args.target and "windows" in args.target) else "tar.gz"

    binary: Path
    expect_static = args.expect_static or bool(args.target and "musl" in args.target)

    if args.binary:
        binary = Path(args.binary).resolve()
        if not binary.is_file():
            raise SystemExit(f"FAIL: binary not found: {binary}")
    else:
        cmd = [CARGO, "build", "--release", "-p", "undertow-node"]
        target_dir = WS / "target"
        if args.target:
            cmd += ["--target", args.target]
            target_dir = target_dir / args.target
        print(f"[package-client] running: {' '.join(cmd)}", flush=True)
        subprocess.run(cmd, cwd=WS, check=True)
        binary = target_dir / "release" / ("undertow-node.exe" if fmt == "zip" else "undertow-node")

    if expect_static:
        verify_elf_static(binary)

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    member = archive_member_name(fmt, args.target, binary)
    label = args.target or f"{platform.system().lower()}-{platform.machine().lower()}"
    archive = out_dir / f"undertow-client-{label}.{fmt}"

    # Stage binary alone in an isolated temp directory so nothing else can be swept in.
    with tempfile.TemporaryDirectory(prefix="ut-client-pkg-") as tmp:
        staged = Path(tmp) / member
        shutil.copyfile(binary, staged)
        if os.name == "posix":
            staged.chmod(0o755)

        if fmt == "tar.gz":
            with tarfile.open(archive, "w:gz", format=tarfile.USTAR_FORMAT) as tf:
                info = tarfile.TarInfo(name=member)
                info.size = staged.stat().st_size
                info.mode = 0o755
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                with open(staged, "rb") as f:
                    tf.addfile(info, f)
        else:
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
                zi = zipfile.ZipInfo(filename=member, date_time=(1980, 1, 1, 0, 0, 0))
                zi.external_attr = 0o755 << 16
                zi.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(zi, staged.read_bytes())

    verify_archive(archive, member)
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    print(f"[package-client] sha256={sha}")
    print(f"[package-client] artifact={archive}")


if __name__ == "__main__":
    main()
