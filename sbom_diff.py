#!/usr/bin/env python3
"""Offline release gate for a documented subset of CycloneDX JSON."""
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote


class InvalidInput(ValueError):
    """A manifest or policy cannot be evaluated safely."""


SPDX_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]*")
PURL = re.compile(r"pkg:[a-z0-9.+-]+/[^?#\s]+")


def read_json(path):
    def unique_object(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise InvalidInput(f"duplicate JSON key: {key}")
            data[key] = value
        return data

    try:
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    except (OSError, UnicodeError, ValueError) as exc:
        raise InvalidInput(f"{path}: {exc}") from exc


def license_id(value):
    return isinstance(value, str) and SPDX_ID.fullmatch(value) is not None


def manifest(data):
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise InvalidInput("expected a CycloneDX JSON object")
    if data.get("specVersion") not in ("1.5", "1.6"):
        raise InvalidInput("supported CycloneDX versions are 1.5 and 1.6")
    if not isinstance(data.get("components"), list):
        raise InvalidInput("components must be an explicit array")
    out = {}
    for i, c in enumerate(data["components"], 1):
        label = f"component {i}"
        if not isinstance(c, dict) or c.get("components"):
            raise InvalidInput(f"{label}: expected a flat component")
        purl, version = c.get("purl"), c.get("version")
        if not isinstance(purl, str) or not PURL.fullmatch(purl):
            raise InvalidInput(f"{label}: missing or unsupported PURL (no qualifiers/subpaths)")
        if not isinstance(version, str) or not version.strip():
            raise InvalidInput(f"{label}: missing version")
        package, sep, purl_version = purl.rpartition("@")
        if not sep:
            package = purl
        elif not package.rsplit("/", 1)[-1] or unquote(purl_version) != version:
            raise InvalidInput(f"{label}: PURL version does not match component version")
        if "@" in package or not package.rsplit("/", 1)[-1]:
            raise InvalidInput(f"{label}: malformed package identity")
        if package in out:
            raise InvalidInput(f"{label}: duplicate package identity {package}")
        entries = c.get("licenses")
        if not isinstance(entries, list) or not entries:
            raise InvalidInput(f"{label}: explicit license IDs required")
        ids = set()
        for entry in entries:
            entry = entry.get("license") if isinstance(entry, dict) else None
            if not isinstance(entry, dict) or not license_id(entry.get("id")):
                raise InvalidInput(f"{label}: use license.id entries, not names or expressions")
            ids.add(entry["id"])
        out[package] = {"version": version, "licenses": sorted(ids)}
    return out


def policy(data):
    if not isinstance(data, dict) or set(data) != {"denyLicenses"}:
        raise InvalidInput("policy must contain exactly denyLicenses")
    ids = data["denyLicenses"]
    if not isinstance(ids, list) or not all(license_id(i) for i in ids):
        raise InvalidInput("denyLicenses must be an array of license IDs")
    return set(ids)


def compare(old, new, denied):
    changes, violations = [], []
    for package in sorted(old.keys() | new.keys()):
        before, after = old.get(package), new.get(package)
        if before == after:
            continue
        changes.append({"package": package, "kind": (
            "added" if before is None else "removed" if after is None else "changed"
        ), "before": before, "after": after})
        introduced = set((after or {}).get("licenses", [])) - set((before or {}).get("licenses", []))
        violations.extend({"package": package, "license": i} for i in sorted(introduced & denied))
    return {"status": "blocked" if violations else "pass", "changes": changes,
            "violations": violations}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="baseline CycloneDX JSON")
    parser.add_argument("candidate", help="candidate CycloneDX JSON")
    parser.add_argument("--policy", required=True, help="JSON deny-list policy")
    args = parser.parse_args(argv)
    try:
        result = compare(manifest(read_json(args.baseline)), manifest(read_json(args.candidate)),
                         policy(read_json(args.policy)))
    except InvalidInput as exc:
        print(f"SBOM gate could not evaluate input: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["violations"] else 0


if __name__ == "__main__":
    sys.exit(main())
