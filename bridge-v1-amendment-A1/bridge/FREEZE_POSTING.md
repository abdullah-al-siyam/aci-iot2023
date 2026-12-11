# Bridge v1 freeze: public posting (outside the manifest)

- Verified 2026-12-11 06:43 UTC (12:43 +06) by an anonymous clone of https://github.com/abdullah-al-siyam/aci-iot2023:
  tag `bridge-v1-freeze` -> commit 0b8f4c532c24ac56610e7d71f7e9d03c4c2a0af7 (2026-12-11 12:26:39 +0600).
- `bridge-v1-preregistration/bridge/FREEZE_MANIFEST.sha256` in the tag has SHA-256
  7dc26c0c5396080eba612f6a2383520bf69284ae7e08a0b33bb0f5e7cefde63c and is byte-identical to the workspace manifest;
  the protocol file is byte-identical; all 48 code and record files in the tag verify against the manifest (the 8 data
  and model files are hashed only, not published).
- The workspace manifest verifies (56 of 56 files) immediately before the run.
- The bridge study run (bridge/run_bridge.py) starts after this line.
