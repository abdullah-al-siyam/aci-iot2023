# Bridge experiment v1 - pre-registration freeze (TEAM RESEARCH: ARCADE-NIDS + EIM)

- Protocol: `bridge/PROTOCOL_bridge_v1.18.md`, approved by the supervisor on 11 Dec 2026 (see `bridge/FREEZE_RECORD.md`).
- Frozen: 2026-12-11T06:20:34+00:00 (UTC).
- Manifest: `bridge/FREEZE_MANIFEST.sha256` (sha256sum format, 56 files, paths relative to the workspace root),
  SHA-256 of the manifest file: `7dc26c0c5396080eba612f6a2383520bf69284ae7e08a0b33bb0f5e7cefde63c`.
- The manifest covers the protocol, the freeze record, every Python file the study run imports, the input files
  (cleaned tables, splits, feature lists, the four seed-0 model files; the data and model files themselves are not in
  this folder, only their hashes), the step D dry-run records and the pinned package versions.
- `bridge/FREEZE_CHECKS.json`: the EIM v6 code used by the bridge is unchanged against the v5/v6 manifests, and the
  four files of the public EIM v3 record (src/mutation.py, src/common.py, pcap_val/extractor.py,
  pcap_val/validate_mutator.py) are unchanged against their v3 hashes.
- No bridge study run on real data was made before this record was published. The study code
  (`bridge/run_bridge.py`) refuses to run unless the manifest verifies.

Verify: `sha256sum bridge/FREEZE_MANIFEST.sha256` must print the value above; inside a full workspace,
`sha256sum -c bridge/FREEZE_MANIFEST.sha256` must report OK for every file.
