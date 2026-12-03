"""Build the vahan wheel and verify it pulls in no server dependencies."""

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER_ONLY = ("fastapi", "starlette", "sse_starlette", "alembic", "sqlalchemy", "vahak")

CHECK = f"""
import importlib.util
found = [name for name in {SERVER_ONLY!r} if importlib.util.find_spec(name)]
assert not found, f"installing only vahan brought server code: {{found}}"
import vahan.cli, vahan.grant_loop, vahak_protocol
from pathlib import Path
box = Path(vahan.__file__).parent / "sandbox"
assert (box / "Containerfile").is_file(), "the runtime Containerfile must ship with vahan"
assert (box / "harness" / "boot.py").is_file(), "the harness must ship with vahan"
"""


def run(*argv, **kwargs):
    done = subprocess.run(argv, capture_output=True, text=True, **kwargs)
    if done.returncode:
        sys.exit(f"failed: {' '.join(map(str, argv))}\n{done.stdout}\n{done.stderr}")
    return done.stdout


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", default=f"{sys.version_info[0]}.{sys.version_info[1]}")
    parser.add_argument("--find-links", type=Path, help="Extra wheel folder (e.g. vahak-protocol)")
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="vahan-wheel-"))
    try:
        wheels = work / "wheels"
        run("uv", "build", "--wheel", "--out-dir", wheels, cwd=ROOT)
        env = work / "env"
        run("uv", "venv", "--seed", "--python", args.python, env)
        python = env / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
        wheel = next(wheels.glob("vahan-*.whl"))
        extra = ["--find-links", str(args.find_links)] if args.find_links else []
        run(python, "-m", "pip", "install", "--quiet", *extra, str(wheel), cwd=work)
        run(python, "-I", "-c", CHECK, cwd=work)
        run(env / python.parent.name / "vahan", "--help", cwd=work)
        print(f"ok  vahan installs alone on Python {args.python}")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
