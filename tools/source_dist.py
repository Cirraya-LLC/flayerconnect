"""Create a reproducible FlayerConnect source distribution from committed HEAD."""

import argparse
import gzip
import hashlib
import os
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
VERSION = re.compile(
    r"^[ \t]*project\(\s*FlayerConnect\s+VERSION\s+"
    r"((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2})(?=\s|\))",
    re.MULTILINE,
)
REQUIRED = (
    "CMakeLists.txt",
    "cmake/Compiler.cmake",
    "cmake/Command.cmake",
    "cmake/Core.cmake",
    "cmake/Tests.cmake",
    "cmake/Install.cmake",
    "cmake/RouteSDK.cmake",
    "README.md",
    "README.zh-CN.md",
    "docs/control.md",
    "docs/control.zh-CN.md",
    "docs/control-routes.md",
    "docs/control-routes.zh-CN.md",
    "docs/gateways.md",
    "docs/gateways.zh-CN.md",
    "docs/relay-plan.md",
    "docs/relay-plan.zh-CN.md",
    "src/control/managed.cpp",
    "src/control/managed_watch.cpp",
    "tools/control.py",
    "tools/control_owner.py",
    "tools/control_policy.py",
    "tools/control_store.py",
    "tools/control_routes.py",
    "tools/control_client.py",
    "tools/control_common.py",
    "tools/service_files.py",
    "tools/service_managers.py",
    "tools/service_runtime.py",
    "tools/service_reload.py",
    "tools/service.py",
    "tools/metrics.py",
    "tools/metrics_fields.py",
    "tools/metrics_network.py",
    "panel/terminal_ui/__init__.py",
    "tests/control_routes.py",
    "tests/overlay_bench.py",
    "tests/overlay_bench_native.cpp",
    "tests/overlay_bench_support.py",
    "tests/overlay_scale.py",
    "docs/overlay-performance.md",
    "docs/overlay-performance.zh-CN.md",
    "tests/overlay_dns.py",
    "tests/overlay_gateway_linux.py",
    "tests/overlay_nat_linux.py",
    "tests/overlay_lookup.cpp",
    "tests/overlay_punch.py",
    "tests/overlay_relays.py",
    "tests/overlay_withdraw.py",
    "src/overlay/dns.cpp",
    "src/overlay/links.cpp",
    "src/overlay/routes.cpp",
    "src/overlay/relay_plan.cpp",
    "tests/overlay_routing.py",
    "src/overlay/lookup.cpp",
    "src/overlay/local.cpp",
    "tests/control_linux.py",
    "docs/overlay.md",
    "docs/overlay.zh-CN.md",
    "src/overlay/service.cpp",
    "src/tun/tun.cpp",
    "tests/overlay_linux.py",
    "LICENSE",
    "THIRD_PARTY.md",
    "licenses/BSL-1.0.txt",
    "licenses/asio.txt",
    "licenses/curl.txt",
    "licenses/libbpf.txt",
    "licenses/libsodium.txt",
)
PRIVATE = (
    ".env*",
    "*.key",
    "*.pem",
    "*.p12",
    "*.local.conf",
    "*.invite",
    "client.json",
    "control.sqlite3*",
    "membership.signed",
    ".membership-state",
    ".membership-new.*",
    "*.pool*",
    "*.permit*",
    "*.quota",
    "*.pcap*",
    "*.log",
    "cmakeuserpresets.json",
    "compile_commands.json",
)


def project_version(cmake):
    matches = VERSION.findall(cmake)
    if len(matches) != 1:
        raise ValueError("expected one FlayerConnect project version M.m.p")
    return matches[0]


def git(*arguments):
    return subprocess.check_output(
        [
            "git",
            "-c",
            "tar.umask=0022",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.attributesFile=/dev/null",
            *arguments,
        ],
        cwd=ROOT,
    )


def validate(archive, prefix):
    """Reject unsafe extraction paths and common accidental private files."""
    files = set()
    excluded = {".git", ".ds_store", "agents.md", "__pycache__"}
    for entry in archive:
        path = PurePosixPath(entry.name)
        if (
            not path.parts
            or path.parts[0] != prefix
            or ".." in path.parts
            or "\\" in entry.name
            or entry.name != str(path)
            or not (entry.isdir() or entry.isfile())
        ):
            raise ValueError(f"unsafe archive entry {entry.name!r}")
        relative = path.relative_to(prefix)
        filename = PurePosixPath(relative.name.lower())
        if (
            any(part.lower() in excluded for part in relative.parts)
            or relative.parts[:1] in (("build",), ("out",))
            or any(filename.match(pattern) for pattern in PRIVATE)
        ):
            raise ValueError(f"private or generated archive entry {relative!s}")
        if entry.isfile() and entry.size:
            files.add(str(relative))
    for name in REQUIRED:
        if name not in files:
            raise ValueError(f"missing or empty {name}")


def package(output, expected=None):
    # A source archive unpacked inside another checkout must never package it.
    if Path(os.fsdecode(git("rev-parse", "--show-toplevel")).rstrip("\n")) != ROOT:
        raise ValueError("run from a FlayerConnect Git checkout")
    commit = git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    version = project_version(git("show", f"{commit}:CMakeLists.txt").decode())
    if expected is not None and expected != version:
        raise ValueError(f"expected version {expected!r}, found {version!r}")
    prefix = f"flayerconnect-{version}"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        tar = Path(tmp).resolve() / f"{prefix}.tar"
        git("archive", "--format=tar", f"--prefix={prefix}/", f"--output={tar}", commit)
        with tarfile.open(tar) as source:
            validate(source, prefix)
        archive = tar.with_suffix(".tar.gz")
        # Suppress gzip's default input filename and wall-clock timestamp.
        with (
            archive.open("wb") as target,
            gzip.GzipFile(
                filename="", fileobj=target, mode="wb", compresslevel=9, mtime=0
            ) as stream,
        ):
            stream.write(tar.read_bytes())
        checksum = archive.with_suffix(".gz.sha256")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        checksum.write_text(f"{digest}  {archive.name}\n", encoding="ascii")
        # Link complete files into place without overwriting prior artifacts.
        os.link(archive, output / archive.name)
        try:
            os.link(checksum, output / checksum.name)
        except OSError:
            (output / archive.name).unlink()
            raise
    return output / archive.name, output / checksum.name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("out/dist"))
    parser.add_argument("--expect-version", help="require the given M.m.p version")
    args = parser.parse_args()
    try:
        for path in package(args.output, args.expect_version):
            print(path)
    except (
        ValueError,
        OSError,
        subprocess.CalledProcessError,
        tarfile.TarError,
    ) as exc:
        parser.exit(1, f"source distribution failed: {exc}\n")


if __name__ == "__main__":
    main()
