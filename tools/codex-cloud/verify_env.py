"""Inspect an isolated development interpreter. Only the installer invokes this."""
import base64
import hashlib
import importlib.metadata as metadata
from pathlib import Path
import sys

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name


def verify(release):
    prefix = release / "venv"
    assert sys.flags.isolated and sys.version_info[:3] == (3, 12, 14)
    assert sys.implementation.name == "cpython"
    assert sys.prefix != sys.base_prefix and Path(sys.prefix).resolve() == prefix
    pins = {}
    for line in (release / "dev.lock").read_text().splitlines():
        name, version = line.split()[0].split("==")
        pins[canonicalize_name(name)] = version

    found = {}
    for dist in metadata.distributions():
        name = canonicalize_name(dist.metadata["Name"])
        assert name not in found and pins.get(name) == dist.version, name
        found[name] = dist.version
        assert SpecifierSet(dist.metadata.get("Requires-Python", "")).contains("3.12.14"), name
        for item in dist.requires or []:
            requirement = Requirement(item)
            if not requirement.marker or requirement.marker.evaluate():
                version = pins[canonicalize_name(requirement.name)]
                assert requirement.specifier.contains(version), item
        assert dist.files
        for entry in dist.files:
            if not entry.hash:
                continue
            path = Path(dist.locate_file(entry))
            assert path.resolve().is_relative_to(prefix), entry
            digest = hashlib.new(entry.hash.mode, path.read_bytes()).digest()
            assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == entry.hash.value, entry
    assert found == pins and len(found) == 10
    for name, version in sorted(found.items()):
        print(f"{name}=={version}")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Verification requires assertions")
    verify(Path(sys.argv[1]))
