import json
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_server as server


class VerificationTests(unittest.TestCase):
    def test_split_build_and_filter(self):
        with patch.object(server, "run", return_value=0) as run, patch.object(
            sys, "argv", ["verify_server", "--filter", "Name~Example"]
        ):
            self.assertEqual(server.main(), 0)
        restore, build, test = [call.args[0] for call in run.call_args_list]
        self.assertIn("--disable-parallel", restore)
        self.assertIn("--no-restore", build)
        self.assertIn("-p:UseSharedCompilation=false", build)
        self.assertIn("-m:1", build)
        self.assertIn("--no-build", test)
        self.assertEqual(test[-2:], ["--filter", "Name~Example"])

    def test_build_failure_stops_tests(self):
        with patch.object(server, "run", return_value=9) as run, patch.object(
            sys, "argv", ["verify_server", "--no-restore"]
        ):
            self.assertEqual(server.main(), 9)
            run.assert_called_once()

    def test_unhealthy_monitor_prevents_launch(self):
        monitor = Mock()
        for data in ("{}", "broken", '{"t":-100,"emergency":false}',
                     json.dumps(dict(t=time.monotonic(), emergency=True))):
            monitor.read_text.return_value = data
            with patch.object(subprocess, "Popen") as launch:
                self.assertEqual(server.run(["dotnet"], monitor), 75)
                launch.assert_not_called()

    def test_emergency_only_signals_owned_group(self):
        monitor = Mock()
        monitor.read_text.side_effect = [
            json.dumps(dict(t=time.monotonic(), emergency=value)) for value in (False, True)
        ]
        with patch.object(subprocess, "Popen") as launch, patch.object(
            server.os, "killpg", create=True
        ) as kill, patch.object(time, "sleep"):
            child = launch.return_value
            child.returncode = None
            child.wait.side_effect = [subprocess.TimeoutExpired("dotnet", 2), 0]
            self.assertEqual(server.run(["dotnet"], monitor), 75)
            self.assertTrue(launch.call_args.kwargs["start_new_session"])
            self.assertEqual([c.args for c in kill.call_args_list],
                             [(child.pid, signal.SIGTERM), (child.pid, signal.SIGKILL)])


if __name__ == "__main__":
    unittest.main()
