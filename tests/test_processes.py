import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from support import SRC
from test_web import wait_for
from dfir_report.processes import ProcessTree, child_env


SLEEP = "import time; time.sleep(120)"
CHILD = ("import subprocess, sys, time; "
         "p = subprocess.Popen([sys.executable, '-c', " + repr(SLEEP) + "]); "
         "print(p.pid, flush=True); time.sleep(120)")
PARENT = ("import json, sys, time; from dfir_report.processes import ProcessTree, child_env; "
          "p = ProcessTree([sys.executable, '-u', '-c', sys.argv[1]], child_env()); "
          "print(json.dumps([p.pid, int(p.stdout.readline())]), flush=True); time.sleep(120)")


def alive(pid):
    if os.name == "nt":
        import _winapi
        try:
            process = _winapi.OpenProcess(_winapi.SYNCHRONIZE, False, pid)
        except OSError as error:
            if error.winerror == 87:
                return False
            raise
        try:
            return _winapi.WaitForSingleObject(process, 0) == _winapi.WAIT_TIMEOUT
        finally:
            _winapi.CloseHandle(process)
    try:
        os.kill(pid, 0)
        proc = Path(f"/proc/{pid}/stat")
        return not proc.exists() or proc.read_text().split(") ", 1)[1][0] != "Z"
    except ProcessLookupError:
        return False
    except FileNotFoundError:
        return False


class ProcessTests(unittest.TestCase):
    def test_stop_kills_child_and_grandchild(self):
        process = ProcessTree([sys.executable, "-u", "-c", CHILD], child_env())
        try:
            grandchild = int(process.stdout.readline())
            self.assertTrue(alive(process.pid))
            self.assertTrue(alive(grandchild))
            process.stop()
            wait_for(lambda: not alive(process.pid) and not alive(grandchild), seconds=6)
        finally:
            process.close()

    def test_abrupt_parent_death_kills_tree(self):
        with subprocess.Popen([sys.executable, "-u", "-c", PARENT, CHILD],
                              env=child_env(PYTHONPATH=str(SRC)), stdout=subprocess.PIPE) as p:
            try:
                pids = json.loads(p.stdout.readline())
                self.assertTrue(all(alive(pid) for pid in pids))
                p.kill()
                p.wait(6)
                wait_for(lambda: all(not alive(pid) for pid in pids), seconds=6)
            finally:
                if p.poll() is None:
                    p.kill()


if __name__ == "__main__":
    unittest.main()
