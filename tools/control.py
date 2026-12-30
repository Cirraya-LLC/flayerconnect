"""FlayerConnect self-hosted control and device commands."""

import os
import subprocess
import sys
from pathlib import Path

from service_files import Problem


def main():
    os.umask(0o077)
    if len(sys.argv) < 4 or sys.argv[1] != "--binary":
        raise ValueError("invoke through the installed flayer CLI")
    binary = Path(sys.argv[2]).resolve(strict=True)
    action, *args = sys.argv[3:]
    if action == "control":
        import control_owner

        return control_owner.main(binary, args)
    import control_client

    return control_client.main(binary, action, args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, Problem) as exc:
        print(f"flayer: {exc}", file=sys.stderr)
    except (OSError, subprocess.SubprocessError):
        print("flayer: local files or control service unavailable", file=sys.stderr)
    except KeyboardInterrupt:
        sys.exit(130)
    sys.exit(1)
