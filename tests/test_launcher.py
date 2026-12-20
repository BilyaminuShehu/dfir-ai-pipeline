import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from support import ROOT


class LauncherTests(unittest.TestCase):
    def test_shell_launcher_has_lf_and_runs_with_spaces(self):
        launcher = ROOT / "start.sh"
        self.assertNotIn(b"\r", launcher.read_bytes())
        shell = shutil.which("sh")
        if not shell:
            self.skipTest("POSIX shell unavailable")
        with TemporaryDirectory(prefix="launch app ") as directory:
            root = Path(directory)
            shutil.copyfile(launcher, root / launcher.name)
            shutil.copytree(ROOT / "src", root / "src", ignore=shutil.ignore_patterns("__pycache__"))
            result = subprocess.run([shell, str(root / launcher.name), "--help"], capture_output=True,
                                    env={**os.environ, "PATH": str(Path(sys.executable).parent)
                                         + os.pathsep + os.environ["PATH"]}, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"--no-browser", result.stdout)

    @unittest.skipUnless(os.name == "nt", "Windows cmd launcher")
    def test_windows_launcher_skips_windowsapps_and_uses_one_python(self):
        import _winapi
        launcher = ROOT / "Start DFIR Triage.cmd"
        with TemporaryDirectory(prefix="launch app ") as directory:
            root = Path(directory)
            entry = root / launcher.name
            shutil.copyfile(launcher, entry)
            package = root / "src" / "dfir_report"
            package.mkdir(parents=True)
            (package / "__main__.py").write_text("import sys; print(sys.executable); print(sys.argv[1:])",
                                                 encoding="utf-8")
            candidates = [root / label for label in ("WindowsApps", "First Python", "Second Python")]
            for path in candidates:
                _winapi.CreateJunction(str(Path(sys.executable).parent), str(path))
            env = {**os.environ, "PATH": os.pathsep.join(map(str, candidates))}
            result = subprocess.run([os.environ["COMSPEC"], "/d", "/c", "call", str(entry), "--help"],
                                    capture_output=True, input=b"\n", env=env, timeout=15)
            self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
            self.assertEqual(result.stdout.count(b"['serve', '--help']"), 1)
            self.assertIn(b"First Python", result.stdout)
            env["PATH"] = str(candidates[0])
            missing = subprocess.run([os.environ["COMSPEC"], "/d", "/c", "call", str(entry)],
                                     capture_output=True, input=b"\n", env=env, timeout=15)
            self.assertEqual(missing.returncode, 1)
            self.assertIn(b"Python 3.10 or newer was not found on PATH.", missing.stdout)
            self.assertIn(b"Press any key", missing.stdout)


if __name__ == "__main__":
    unittest.main()
