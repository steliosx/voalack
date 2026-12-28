"""Run the three lightweight CI jobs after cloud.py verifies the offline cache."""

import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


# Pin the tested inputs from b0cce7500dc08522745f28359b9326455fbdd383.
# An unrelated tooling commit need not have its parent in a shallow checkout.
TREES = {
    "ci": "159244344f1abac3c4751348f166007181411dd9",
    "packages": "87209442f7658b501f0a46029d77d5119265cf9d",
    "tests/ci": "3e571fd93bfae564665b99805463ba471694d0eb",
    "tests/envelope": "f040f3df73c4a912bd64426f160da15b7723ded4",
}
EPOCH = "1796670226"
SUITES = {"core": 48, "envelope": 87, "launcher": 54}


def check_checkout(repo, head):
    def git(*args):
        return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()

    origin = git("remote", "get-url", "origin").removesuffix("/").removesuffix(".git")
    if origin != "https://github.com/steliosx/voalack" or git("rev-parse", "--show-toplevel") != str(repo):
        raise SystemExit("Unexpected repository")
    if git("rev-parse", "--verify", "HEAD") != head:
        raise SystemExit("HEAD differs from the assigned commit")
    if git("status", "--porcelain", "--untracked-files=all"):
        raise SystemExit("Working tree changed. Existing work preserved.")
    trees = git("ls-tree", head, "--", *TREES)
    expected = {f"040000 tree {digest}\t{path}" for path, digest in TREES.items()}
    if set(trees.splitlines()) != expected:
        raise SystemExit("CI, package or test inputs differ from the reviewed trees")
    return trees


def export_inputs(repo, head, target):
    # Read each pinned blob directly. Do not apply checkout filters or archive attributes.
    listing = subprocess.check_output(
        ["git", "-C", repo, "ls-tree", "-r", "-z", head, "--", *TREES]
    )
    for row in listing.rstrip(b"\0").split(b"\0"):
        spec, name = row.decode().split("\t", 1)
        mode, kind, oid = spec.split()
        path = target / name
        if kind != "blob" or mode not in ("100644", "100755") or not path.resolve().is_relative_to(target):
            raise SystemExit("Unexpected test input")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(subprocess.check_output(["git", "-C", repo, "cat-file", "blob", oid]))
        # Reproduce the reference extraction under umask 077. The wheel preserves
        # source permissions for SQL resources and license files.
        path.chmod(int(mode, 8) & 0o700)


def run(log, *args, cwd, env=None, output=None):
    print(f"cd {shlex.quote(str(cwd))} && {shlex.join(map(str, args))}", file=log)
    result = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(f"exit={result.returncode}", file=log)
    if output:
        output.write_bytes(result.stdout)
    elif result.stdout:
        print(result.stdout.decode(errors="replace").rstrip(), file=log)
    result.check_returncode()


def run_suite(log, name, src, wheels, work, out):
    work.mkdir()
    out.mkdir()
    (work / "home").mkdir()
    (work / "tmp").mkdir()
    # Supply only local paths to pip, including the isolated build subprocesses.
    # The launcher fixtures override the fail-closed command defaults with fakes.
    env = dict(
        PATH=str(Path(sys.executable).parent) + os.pathsep + os.defpath,
        LANG="C.UTF-8", TZ="UTC", SOURCE_DATE_EPOCH=EPOCH,
        HOME=str(work / "home"), TMPDIR=str(work / "tmp"),
        SRC=str(src), OUT=str(out), WORK=str(work),
        PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
        PIP_NO_INDEX="1", PIP_FIND_LINKS=str(wheels), PIP_CONFIG_FILE=os.devnull,
        PIP_NO_CACHE_DIR="1", PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1",
        PIP_LOG=str(out / "pip.log"), GH="false", SMOLVM="false",
    )
    script = src / "ci" / f"run_{name}_tests.sh"
    run(log, "sha256sum", script, cwd=src)
    run(log, "python3", "-I", "-c", "import sys; print(sys.version); assert sys.version_info[:3] == (3, 12, 14)",
        cwd=src, env=env)
    run(log, "sh", script, cwd=src, env=env)
    py = work / "venv" / "bin" / "python"
    run(log, py, "-I", "-m", "pip", "check", cwd=work, env=env, output=out / "pip-check.txt")
    run(log, py, "-I", "-m", "pip", "freeze", "--all", cwd=work, env=env, output=out / "inventory.txt")
    checker = Path(__file__).resolve().with_name("check_suite.py")
    run(log, py, "-I", "-B", checker, src, out, str(SUITES[name]), cwd=work, env=env,
        output=out / "validation.txt")


def main():
    if len(sys.argv) != 5 or not all(Path(arg).is_absolute() for arg in sys.argv[1:4]):
        raise SystemExit("Expected absolute checkout, verified wheel and new evidence paths, then HEAD SHA")
    if sys.implementation.name != "cpython" or sys.version_info[:3] != (3, 12, 14):
        raise SystemExit("Requires CPython 3.12.14")
    os.umask(0o077)
    os.environ.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1",
                      GIT_OPTIONAL_LOCKS="0")
    repo, wheels, evidence = (Path(arg).resolve() for arg in sys.argv[1:4])
    head = sys.argv[4]
    if Path(sys.argv[3]).is_symlink() or evidence.is_relative_to(repo) or evidence.is_relative_to(wheels):
        raise SystemExit("Unsafe evidence path")
    files = sorted(wheels.glob("*.whl"))
    if len(files) != 10:
        raise SystemExit("Expected the verified ten-wheel cache")
    trees = check_checkout(repo, head)
    evidence.mkdir(mode=0o700)
    with (evidence / "wheels.sha256").open("x") as hashes:
        for wheel in files:
            print(hashlib.sha256(wheel.read_bytes()).hexdigest(), wheel.name, sep="  ", file=hashes)
    failed = []
    with (evidence / "commands.log").open("x", buffering=1) as log, tempfile.TemporaryDirectory(
        prefix="voalack-suites-", dir=evidence.parent
    ) as temporary:
        print(f"HEAD {head}\n{trees}\nSource epoch {EPOCH}. Pip index and cache disabled.", file=log)
        tmp = Path(temporary)
        src = tmp / "src"
        src.mkdir()
        export_inputs(repo, head, src)
        for name, expected in SUITES.items():
            print(f"Starting {name}", flush=True)
            try:
                run_suite(log, name, src, wheels, tmp / name, evidence / name)
                print(f"PASS {name} ({expected})", flush=True)
            except subprocess.CalledProcessError as exc:
                print(f"FAIL {name} at {exc.cmd[0]}, exit {exc.returncode}. See {evidence}", flush=True)
                failed.append(name)
            run(log, "du", "-sh", tmp / name, cwd=tmp)
    check_checkout(repo, head)
    if failed:
        raise SystemExit("Failed suites: " + ", ".join(failed))
    print(f"PASS {sum(SUITES.values())} tests, no skips, reference wheels matched, clean checkout")


if __name__ == "__main__":
    main()
