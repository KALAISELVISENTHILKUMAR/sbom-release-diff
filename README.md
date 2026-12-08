# SBOM Release Diff

A dependency change can introduce a disallowed license even when all tests pass. This offline, standard-library Python tool compares baseline and release-candidate SBOMs by package identity and can block the release when a configured license appears on an added or changed package.

```sh
python3 sbom_diff.py baseline.json candidate.json --policy policy.json
python3 -m unittest discover -v
```

The synthetic example reports one added, one changed, and one removed package; the new package triggers the example policy. Output is deterministic JSON. Exit codes: **0** passes, **1** blocks on policy, and **2** indicates invalid arguments or unreadable/unsupported input. A CI consumer should block on either nonzero code; attach standard output as an artifact when present.

Policy is a local JSON file, e.g. `{"denyLicenses":["AGPL-3.0-only"]}`. The fixture choice is illustrative, not legal advice. The gate checks *newly introduced* IDs, not historical violations; use an empty baseline with an explicit `components` array for a full first audit.

**Supported subset:** CycloneDX 1.5/1.6 JSON with a flat components array, one version per full versionless PURL, nonempty component versions and explicit `license.id` entries. PURLs must be consistently canonicalized by the producer; qualifiers, subpaths, nested components, named licenses and SPDX expressions are outside this prototype. Unsupported evidence fails closed rather than making a release decision. This is not a full CycloneDX or SPDX validator, a legal approval, or a vulnerability scanner. All examples are synthetic; no external systems, credentials or packages are needed.

This is an AI-assisted portfolio starter built from synthetic examples. Hosted CI, a production SBOM feed, and deployment have not been tested.
