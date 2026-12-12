A DS line is a key tag, an algorithm, a digest type, and hex, and a SHA-256 digest is 64 hex digits.

![Checks](https://github.com/bde-labs/ds-rr-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-green)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/ds-rr-check ds-rr-check samples/clean-ds.txt
pipx install git+https://github.com/bde-labs/ds-rr-check
python3 -B -m ds_rr_check samples/clean-ds.txt
```

The last command prints:

```text
key-tag 12345
algorithm 3 DSA
digest-type 2 SHA-256
hex-digits 64
```

## What it checks

The tool reports the key tag, algorithm, digest type, hex digit count, and findings. The published lengths for digest types 1, 2, and 4 are 40, 64, and 96 hex digits respectively. Algorithm 5 or 7 is a different finding from digest type 1.

## Scope and non-goals

The input is one saved DS presentation line, with an optional DS token and optional parentheses around the hex. The samples are made up. The tool works offline. It does not query DNS, hash a DNSKEY, recompute a digest, or compute a key tag. It does not accept owner names, TTLs, classes, or comments.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
