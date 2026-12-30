"""Check local dependency boundaries without a Git checkout or compilation database."""

import re
from graphlib import TopologicalSorter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
LOCAL = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)
GENERATED = {"observe.bpf.inc", "relay.bpf.inc"}


def dependencies(path):
    for name in LOCAL.findall(path.read_text()):
        if name in GENERATED:
            continue
        for root in (path.parent, SRC, ROOT / "include"):
            header = root / name
            if header.is_file():
                break
        else:
            raise ValueError(f"{path}: cannot resolve {name}")
        header = header.resolve()
        if not header.is_relative_to(ROOT):
            raise ValueError(f"{path}: include outside source tree")
        if (
            header.parent == SRC / "cli"
            and path != SRC / "main.cpp"
            and path.parent != SRC / "cli"
        ):
            raise ValueError(f"{path}: core depends on CLI header {name}")
        yield header


def main():
    files = [p for p in SRC.rglob("*") if p.suffix in {".c", ".cpp", ".h", ".hpp"}]
    edges = {path: set(dependencies(path)) for path in files}
    list(TopologicalSorter(edges).static_order())

    # The C SDK must remain buildable without Asio, the CLI or any of the
    # device, kernel and transport modules. Check indirect includes too.
    kernel = SRC / "routing"
    pending = [
        kernel / name
        for name in ("fast.c", "demand.cpp", "routing.cpp", "route_api.cpp")
    ]
    visited = set()
    while pending:
        path = pending.pop()
        if path in visited:
            continue
        visited.add(path)
        if path.parent != kernel and not path.is_relative_to(ROOT / "include"):
            raise ValueError(f"routing SDK depends on {path.relative_to(ROOT)}")
        pending.extend(dependencies(path))
    print(
        f"Native modules checked, {len(files)} files and {len(visited)} SDK dependencies"
    )


if __name__ == "__main__":
    main()
