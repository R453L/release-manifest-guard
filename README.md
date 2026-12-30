# Release Manifest Guard

A single file release gate for Python projects. It walks a release root,
honours gitignore semantics, hashes every shipped file, and fails the
release when a secret shape is found anywhere in the ship set, including
inside archives and encoded forms. Secret values are never echoed in the
output, only the finding kind and path.

## Use

```bash
python3 release_manifest.py path/to/release-root
python3 release_manifest.py --format markdown path/to/release-root
```

Exit code 0 means PASS with a deterministic manifest of shipped files,
byte counts and sha256 digests. A nonzero exit means FAIL with findings
listed by kind, and the release must not ship.

## Tests

```bash
python3 -m unittest test_release_manifest.py
```

110 tests cover secret names and filenames, assignment forms, encoded
transforms, environment fallbacks, archives, benign placeholders,
gitignore semantics, integrity and performance shapes.
