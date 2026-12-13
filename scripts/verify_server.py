"""Run the local Server build and tests without overlapping compiler and test hosts."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def monitor_path():
    marker = Path.home() / "app/pandalabs/machine.json"
    if sys.platform == "linux" and marker.exists():
        if json.loads(marker.read_text())["machine_id"] == "tcloud-sh-02":
            return Path(f"/run/user/{os.getuid()}/sh02-resource/status")
    return None


def pressure_reason(path):
    try:
        sample = json.loads(path.read_text())
        if not 0 <= time.monotonic() - sample["t"] <= 30:
            return "stale host monitor"
        if sample["emergency"] is True:
            return "sustained emergency pressure"
        if sample["emergency"] is False:
            return None
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return "unavailable host monitor"


def stop_group(child):
    # Keep the leader unreaped until escalation, so its group ID cannot be reused.
    try:
        os.killpg(child.pid, signal.SIGTERM)
        time.sleep(10)
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait()


def run(command, monitor):
    if monitor is None:
        return subprocess.call(command, cwd=ROOT)
    reason = pressure_reason(monitor)
    if not reason:
        child = subprocess.Popen(command, cwd=ROOT, start_new_session=True)
        try:
            while True:
                try:
                    return child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    reason = pressure_reason(monitor)
                    if reason:
                        break
        finally:
            if child.returncode is None:
                stop_group(child)
    print(f"Server verification stopped: {reason}", file=sys.stderr)
    return 75


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("build", "test", "verify"), default="verify", nargs="?")
    parser.add_argument("--filter")
    parser.add_argument("--no-restore", action="store_true")
    args = parser.parse_args()
    monitor = monitor_path()
    if monitor:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    if args.phase != "test":
        if not args.no_restore:
            result = run(["dotnet", "restore", "PandaAuth.Server.slnx",
                          "--disable-parallel", "-m:1", "-p:UseSharedCompilation=false"], monitor)
            if result:
                return result
        result = run(["dotnet", "build", "PandaAuth.Server.slnx", "--nologo", "--no-restore",
                      "--disable-build-servers", "-m:1", "-p:UseSharedCompilation=false"], monitor)
        if result or args.phase == "build":
            return result
    test = ["dotnet", "test", "tests/PandaAuth.Tests/PandaAuth.Tests.csproj",
            "--nologo", "--no-build", "--no-restore"]
    if args.filter:
        test.extend(["--filter", args.filter])
    return run(test, monitor)


if __name__ == "__main__":
    sys.exit(main())
