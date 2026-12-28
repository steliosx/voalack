"""Provision and verify the private development profile. Run with python3.12 -I -B."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parents[1]
HOME = REPO.parent / ".voalack-cloud"
CURRENT = HOME / "current"
ORIGIN = "https://github.com/steliosx/voalack"
PROFILE = ("dev.lock", "inputs.sha256")
PIP = ("-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir")


def require(condition, reason):
    if not condition:
        raise SystemExit("BLOCKED: " + reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(
        ["git", "--no-optional-locks", "--no-replace-objects", "-C", REPO, *args], text=True
    ).strip()


def checkout():
    require(sys.flags.isolated and sys.dont_write_bytecode, "use python3.12 -I -B")
    require(sys.implementation.name == "cpython" and sys.version_info[:3] == (3, 12, 14),
            "CPython 3.12.14 required")
    require(TOOLS == REPO / "tools/codex-cloud", "unexpected tool location")
    require(git("rev-parse", "--show-toplevel") == str(REPO), "unexpected Git root")
    origin = git("remote", "get-url", "origin").removesuffix("/").removesuffix(".git")
    require(origin == ORIGIN, "unexpected origin")
    head = git("rev-parse", "--verify", "HEAD")
    tree = git("rev-parse", head + ":tools/codex-cloud")
    require(tree == os.environ.get("VOALACK_TOOLS_TREE"), "missing or different reviewed tools tree")
    # Compare actual bytes directly, even if Git would suppress a worktree change.
    for row in git("ls-tree", "-r", tree).splitlines():
        spec, name = row.split("\t", 1)
        mode, kind, oid = spec.split()
        path = TOOLS / name
        require(mode in ("100644", "100755") and kind == "blob" and path.parent == TOOLS,
                "unexpected tools entry")
        require(path.is_file() and not path.is_symlink() and
                git("hash-object", "--no-filters", path) == oid, "modified tool: " + name)
    for line in (TOOLS / "inputs.sha256").read_text().splitlines():
        expected, name = line.split("  ", 1)
        path = REPO / name
        require(path.resolve() == path and path.is_file() and sha(path) == expected,
                "changed input: " + name)
    dirty = bool(git("status", "--porcelain", "--untracked-files=all"))
    print("Checkout", REPO, head, "changed" if dirty else "clean", flush=True)
    return head, tree, dirty


def lock():
    pins = {}
    for line in (TOOLS / "dev.lock").read_text().splitlines():
        match = re.fullmatch(r"([A-Za-z0-9.-]+)==([0-9.]+) --hash=sha256:([0-9a-f]{64})", line)
        require(match, "invalid lock entry")
        name, version, digest = match.groups()
        stem = re.sub("[-.]+", "_", name.lower())
        filename = f"{stem}-{version}-py3-none-any.whl"
        require(filename not in pins, "duplicate dependency")
        pins[filename] = (name, version, digest)
    require(len(pins) == 10, "incomplete development profile")
    return pins


def verify_wheels(directory):
    pins = lock()
    require(directory.is_dir() and not directory.is_symlink(), "missing wheel cache")
    require({p.name for p in directory.iterdir()} == pins.keys(), "unexpected wheel inventory")
    for filename, (_, _, expected) in pins.items():
        path = directory / filename
        require(path.is_file() and not path.is_symlink() and sha(path) == expected,
                "wheel digest mismatch: " + filename)


def download(directory):
    # Ignore curlrc. No redirects, alternate indexes, pip configuration or source builds.
    curl = ["curl", "-q", "--fail", "--silent", "--show-error", "--proto", "=https",
            "--retry", "2", "--max-time", "60", "--max-filesize", "10000000"]
    for filename, (name, version, expected) in lock().items():
        print("Fetching", filename, flush=True)
        api = f"https://pypi.org/pypi/{name}/{version}/json"
        release = json.loads(subprocess.check_output([*curl, api]))
        matches = [item for item in release["urls"] if item["filename"] == filename
                   and item["packagetype"] == "bdist_wheel" and not item["yanked"]
                   and item["digests"]["sha256"] == expected]
        require(len(matches) == 1, "missing or changed release: " + filename)
        url = matches[0]["url"]
        parsed = urlsplit(url)
        require(parsed.scheme == "https" and parsed.netloc == "files.pythonhosted.org"
                and re.fullmatch(r"/packages/[0-9a-f/]+/" + re.escape(filename), parsed.path)
                and not parsed.query and not parsed.fragment, "unexpected distribution URL")
        path = directory / filename
        subprocess.run([*curl, "--output", path, url], check=True)
        require(sha(path) == expected, "download digest mismatch: " + filename)


def inventory(release):
    entries = {}
    for path in sorted(release.rglob("*")):
        name = str(path.relative_to(release))
        if name == "SNAPSHOT.json":
            continue
        if path.is_symlink():
            entries[name] = ["link", os.readlink(path)]
        elif path.is_dir():
            entries[name] = ["directory"]
        else:
            require(path.is_file(), "unexpected file type")
            entries[name] = ["sha256", sha(path)]
        entries[name].append(path.lstat().st_mode)
    return (json.dumps({"release": str(release), "files": entries}, sort_keys=True) + "\n").encode()


def check_profile(release, tree):
    require((release / "tools.tree").read_text().strip() == tree, "tool revision differs")
    for name in PROFILE:
        require(sha(release / name) == sha(TOOLS / name), "profile changed: " + name)
    verify_wheels(release / "wheels")
    python = release / "venv/bin/python"
    subprocess.run([python, "-I", "-B", TOOLS / "verify_env.py", release], check=True)
    subprocess.run([python, *PIP, "check"], check=True)


def verify(tree, expected=None):
    require(CURRENT.is_symlink(), "no installed development profile")
    release = CURRENT.resolve()
    require(release.parent == HOME and release.name.startswith("release-"), "unsafe release")
    record = release / "SNAPSHOT.json"
    require(record.is_file() and not record.is_symlink(), "missing snapshot")
    receipt = sha(record)
    if expected is not None:
        require(receipt == expected, "owner receipt mismatch")
    require(inventory(release) == record.read_bytes(), "installed profile changed")
    check_profile(release, tree)
    print("Receipt SHA-256", receipt, flush=True)
    return release


def install(head, tree, rebuild):
    HOME.mkdir(mode=0o700, exist_ok=True)
    with os.fdopen(os.open(HOME / "setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(CURRENT.is_symlink() or not CURRENT.exists(), "unexpected current path")
        cache = None
        if CURRENT.is_symlink():
            if not rebuild:
                verify(tree)
                return
            previous = CURRENT.resolve()
            require(previous.parent == HOME and previous.name.startswith("release-"), "unsafe release")
            cache = previous / "wheels"
            verify_wheels(cache)
        elif rebuild:
            raise SystemExit("BLOCKED: no local profile to rebuild")
        stage = Path(tempfile.mkdtemp(dir=HOME, prefix="release-"))
        link = HOME / ("candidate-" + stage.name)
        try:
            for name in PROFILE:
                shutil.copyfile(TOOLS / name, stage / name)
            (stage / "tools.tree").write_text(tree + "\n")
            wheels = stage / "wheels"
            if cache:
                shutil.copytree(cache, wheels)
            else:
                wheels.mkdir()
                download(wheels)
            verify_wheels(wheels)
            subprocess.run([sys.executable, "-I", "-B", "-m", "venv", stage / "venv"], check=True)
            subprocess.run([stage / "venv/bin/python", *PIP, "install", "--no-index",
                            "--find-links", wheels, "--only-binary=:all:", "--require-hashes",
                            "--no-compile", "-r", stage / "dev.lock"], check=True)
            check_profile(stage, tree)
            snapshot = stage / "SNAPSHOT.json"
            snapshot.write_bytes(inventory(stage))
            require(snapshot.read_bytes() == inventory(stage), "unstable installation")
            require(checkout() == (head, tree, False), "checkout changed during setup")
            receipt = sha(snapshot)
            link.symlink_to(stage.name)
            os.replace(link, CURRENT)
            print("Receipt SHA-256", receipt)
        finally:
            if link.is_symlink():
                link.unlink()
            if CURRENT.resolve() != stage:
                shutil.rmtree(stage)


def main():
    os.umask(0o077)
    os.environ.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1",
                      GIT_OPTIONAL_LOCKS="0", PIP_CONFIG_FILE=os.devnull)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("install").add_argument("--rebuild", action="store_true")
    commands.add_parser("check").add_argument("--receipt")
    tests = commands.add_parser("test")
    tests.add_argument("--receipt", required=True)
    tests.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    head, tree, dirty = checkout()
    require(HOME.resolve() == HOME and not HOME.is_symlink(), "unsafe tool home")
    require(not dirty or args.action == "check", "preserve uncommitted work")
    if args.action == "install":
        install(head, tree, args.rebuild)
    else:
        release = verify(tree, args.receipt)
        if args.action == "test":
            evidence = args.evidence.resolve()
            require(evidence.parent == REPO.parent and not evidence.exists()
                    and not args.evidence.is_symlink(), "choose a new directory beside the checkout")
            subprocess.run([sys.executable, "-I", "-B", TOOLS / "run_tests.py",
                            REPO, release / "wheels", evidence, head], check=True)
            require(checkout() == (head, tree, False), "checkout changed during tests")
            verify(tree, args.receipt)
    print("READY_WITH_LIMITATIONS" if dirty else "READY")


if __name__ == "__main__":
    main()
