# EIM v3 — public pre-registration record

Frozen: 2026-11-28T11:17:08Z (UTC).
SHA-256 of the manifest `eim/PREREGISTRATION_v3.sha256`: `488b0af2cc8ab17b058b475445c0cfdbd305763998f52cd3091563da76b13f38`

The manifest lists the SHA-256 of every protocol document and code file that shapes a v3 result (29 files,
all included here) and of every study input data file (not included; obtain from the original sources and compare the
hashes). No v3 run on study data was made before this record was published. Any later change is a numbered amendment.

Verify: `python3 -m eim.v3.freeze --verify` in a workspace that also contains the data files at the listed paths.
