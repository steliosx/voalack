"""Inspect one CI job's evidence with its disposable virtual environment."""

from hashlib import sha256
from importlib import import_module
from importlib.metadata import distribution, version
from pathlib import Path
import sys
import sysconfig
from xml.etree import ElementTree
from zipfile import ZipFile

from packaging.specifiers import SpecifierSet


WHEELS = {
    "alerta-ack-core": "b6c5db846135b9d0e48946c8f37330dfc31209f2e8e98e505bb743b85677acb8",
    "voalack": "28ca84c78f63d372781cf1ed5164a8004679cb1f0c88a8ea67bd73e79d3da6d9",
}


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def check_results(out, expected):
    require((out / "pytest-exit.txt").read_text().strip() == "pytest exit: 0", "pytest exit mismatch")
    xml = ElementTree.parse(out / "test-results.xml").getroot()
    suites = list(xml.iter("testsuite"))
    cases = list(xml.iter("testcase"))
    total = sum(int(s.get("tests")) for s in suites)
    require(len({(case.get("classname"), case.get("name")) for case in cases}) == len(cases), "Duplicate case")
    require(total == len(cases) == expected, f"Expected {expected} cases, saw {total} tests and {len(cases)} cases")
    for bad in ("skipped", "errors", "failures"):
        require(all(int(s.get(bad, "0")) == 0 for s in suites), f"JUnit reports {bad}")
    for case in cases:
        require(all(case.find(tag) is None for tag in ("skipped", "error", "failure")), "Unsuccessful case")
    print(f"{out.name}: {expected} passed, 0 skipped, 0 errors, 0 failures")


def check_resources(src, wheel, purelib):
    code = src / "packages" / "voalack" / "src"
    resources = {p.relative_to(code).as_posix() for p in (code / "voalack/sql").iterdir()}
    require(len(resources) == 8 and "voalack/sql/observer_inventory.json" in resources, "Unexpected resources")
    with ZipFile(wheel) as archive:
        actual = {name for name in archive.namelist() if name.startswith("voalack/sql/")}
        require(actual == resources, "Packaged resource list differs from source")
        for item in sorted(resources):
            data = (code / item).read_bytes()
            require(archive.read(item) == data == (purelib / item).read_bytes(), f"Resource differs: {item}")
            print(sha256(data).hexdigest(), item)


def check_wheel(name, src, out, purelib):
    wheel = out / "dist" / f"{name.replace('-', '_')}-0.1.0.dev0-py3-none-any.whl"
    digest = sha256(wheel.read_bytes()).hexdigest()
    print(digest, wheel.name)
    require(digest == WHEELS[name], f"Reference digest mismatch: {wheel.name}")
    dist = distribution(name)
    require(dist.metadata["Name"] == name and dist.version == "0.1.0.dev0", f"Wrong distribution: {name}")
    require(SpecifierSet(dist.metadata["Requires-Python"]) == SpecifierSet(">=3.12,<3.13"), "Wrong Python range")
    deps = ["alerta-ack-core==0.1.0.dev0"] if name == "voalack" else []
    require((dist.requires or []) == deps, f"Wrong dependencies: {name}")
    print(name, dist.version, dist.metadata["Requires-Python"], deps)
    if name == "voalack":
        ep, = dist.entry_points.select(group="alerta.plugins", name="voalack")
        require(ep.value == "voalack.plugin:VoalackCapture", "Wrong plugin entry point")
        print(ep)
        check_resources(src, wheel, purelib)


def main():
    src, out = map(Path, sys.argv[1:3])
    purelib = Path(sysconfig.get_path("purelib")).resolve()
    require(sys.prefix != sys.base_prefix and purelib.is_relative_to(Path.cwd() / "venv"), "Wrong interpreter")
    require(version("pytest") == "9.0.3", "Wrong pytest")
    check_results(out, int(sys.argv[3]))
    print("Python", sys.version, "pip", version("pip"), "pytest", version("pytest"))
    if out.name == "launcher":
        return
    require(version("pip") == "26.3" and version("build") == "1.3.0", "Wrong build tools")
    paths = (out / "import-path.txt").read_text().splitlines()
    # Match the ordering recorded by the installed-wheel CI scripts.
    packages = [("alerta-ack-core", "alerta_ack_core")]
    if out.name == "envelope":
        packages.insert(0, ("voalack", "voalack.envelope"))
    require(len(list((out / "dist").glob("*.whl"))) == len(packages), "Wrong wheel count")
    for reported, (name, module) in zip(paths, packages, strict=True):
        check_wheel(name, src, out, purelib)
        actual = Path(import_module(module).__file__).resolve()
        require(actual.is_relative_to(purelib) and actual == Path(reported).resolve(), f"Wrong import: {module}")
        print(module, actual)
    print("Installed imports, reference digests, metadata and applicable resources verified")


if __name__ == "__main__":
    main()
