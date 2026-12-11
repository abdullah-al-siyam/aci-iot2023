# Bridge v1 - Amendment A1 (crash-only fix in EIM reduction), registered 2026-12-11T07:06:37Z

- Original freeze: tag `bridge-v1-freeze`, manifest SHA-256 7dc26c0c5396080eba612f6a2383520bf69284ae7e08a0b33bb0f5e7cefde63c (unchanged, still verifies).
- Amendment manifest: `bridge/FREEZE_MANIFEST_A1.sha256`, SHA-256 `6c99f82b90070b696da8fd754d44e6526b940553f84e4aeead6444247c060f56`.
- What and why: `bridge/AMENDMENT_A1.md`. The first study run stopped inside frozen EIM reduction before any rule list
  or result existed; A1 skips derivations with a complex coefficient instead of stopping. Results of the frozen code
  where it does not crash are unchanged (checked on the dry-run data).
- The study run restarts from the beginning only after this record is public.
