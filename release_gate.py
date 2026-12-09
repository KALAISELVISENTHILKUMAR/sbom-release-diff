"""Compare a trusted baseline with a bounded CI CycloneDX export from stdin."""
import argparse
from contextlib import nullcontext
from hashlib import sha256
import hmac
import json
import re
import sys

from sbom_diff import compare, manifest, policy

LIMIT = 8 * 1024 * 1024


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON property: {key}")
        result[key] = value
    return result


def load(path, limit=LIMIT):
    with (nullcontext(sys.stdin.buffer) if path == "-" else open(path, "rb")) as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("input exceeds allowed byte count")
    return raw, json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("candidate", help="local file or - for stdin")
    parser.add_argument("--policy", required=True)
    parser.add_argument("--expected-baseline-sha256", required=True)
    args = parser.parse_args()
    try:
        pin = args.expected_baseline_sha256
        if not re.fullmatch("[0-9a-f]{64}", pin) or "-" in {args.baseline, args.policy}:
            raise ValueError("baseline requires a lowercase SHA-256 pin and baseline/policy must be files")
        old_bytes, old = load(args.baseline)
        found = sha256(old_bytes).hexdigest()
        if not hmac.compare_digest(found, pin):
            raise ValueError("baseline bytes do not match independently supplied pin")
        p_bytes, rules = load(args.policy, 128 * 1024)
        new_bytes, new = load(args.candidate)
        report = compare(manifest(old), manifest(new), policy(rules))
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Cannot gate release: {exc}", file=sys.stderr)
        return 2
    report["input_sha256"] = {"baseline": found, "candidate": sha256(new_bytes).hexdigest(),
                             "policy": sha256(p_bytes).hexdigest()}
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(report["violations"]))


if __name__ == "__main__":
    sys.exit(main())
