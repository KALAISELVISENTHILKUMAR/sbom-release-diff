# SBOM Release Diff

[Open the live browser tool](https://kalaiselvisenthilkumar.github.io/sbom-release-diff/). Compares two CycloneDX inventories and flags newly introduced deny-listed licenses. It operates while open and is not an always-on service.

A dependency change can introduce a disallowed license even when all tests pass. This offline, standard-library Python tool compares baseline and release-candidate SBOMs by package identity and can block the release when a configured license appears on an added or changed package.

```sh
python3 sbom_diff.py baseline.json candidate.json --policy policy.json
python3 -m unittest discover -v
```

The synthetic example reports one added, one changed, and one removed package; the new package triggers the example policy. Output is deterministic JSON. Exit codes: **0** passes, **1** blocks on policy, and **2** indicates invalid arguments or unreadable/unsupported input. A CI consumer should block on either nonzero code; attach standard output as an artifact when present.

Policy is a local JSON file, e.g. `{"denyLicenses":["AGPL-3.0-only"]}`. The fixture choice is illustrative, not legal advice. The gate checks *newly introduced* IDs, not historical violations; use an empty baseline with an explicit `components` array for a full first audit.

**Supported subset:** CycloneDX 1.5/1.6 JSON with a flat components array, one version per full versionless PURL, nonempty component versions and explicit `license.id` entries. PURLs must be consistently canonicalized by the producer; qualifiers, subpaths, nested components, named licenses and SPDX expressions are outside this prototype. Unsupported evidence fails closed rather than making a release decision. This is not a full CycloneDX or SPDX validator, a legal approval, or a vulnerability scanner. All examples are synthetic; no external systems, credentials or packages are needed.

This is an AI-assisted portfolio starter built from synthetic examples. Hosted CI, a production SBOM feed, and deployment have not been tested.

## Review a real CI-produced local SBOM

After an authorized build exports normalized CycloneDX JSON, pipe it to the additive gate. The original CLI remains available:

```sh
# Demo only: policy owners should keep the real accepted digest independent of the candidate.
BASELINE_SHA=$(python3 -c 'import hashlib; print(hashlib.sha256(open("baseline.json","rb").read()).hexdigest())')
python3 release_gate.py baseline.json - --policy policy.json --expected-baseline-sha256 "$BASELINE_SHA" < candidate.json
python3 -m unittest discover -v
```

Exit 1 blocks a newly introduced deny-listed license; exit 2 fails closed on malformed, unsupported, oversized or unpinned inputs. The report links exact bytes for the baseline, candidate, and policy, but does not authenticate the SBOM generator, artifact or policy. Keep the policy and expected accepted baseline digest outside untrusted changes. Each manifest is capped at 8 MiB, policy at 128 KiB. This is the same limited CycloneDX subset as the original evaluator, not a vulnerability scan or legal opinion. No real release or hosted CI run is claimed; tested locally with fictional release exports. AI-assisted implementation.
