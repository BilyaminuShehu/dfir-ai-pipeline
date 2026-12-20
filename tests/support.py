from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))


def fixture_zip(destination):
    folder = FIXTURES / "velociraptor"
    with ZipFile(destination, "w") as archive:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(folder).as_posix())
    return destination


def run_build(source, output, *extra):
    from dfir_report.__main__ import main

    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        try:
            status = main(["build", "--input", str(source), "--out", str(output), *map(str, extra)])
        except SystemExit as error:
            status = error.code
    return status, stdout.getvalue(), stderr.getvalue()
