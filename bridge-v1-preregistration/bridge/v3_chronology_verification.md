# Verification log: ARCADE attack model fixed before EIM v3 ran (bridge protocol section 10)

Checked: 10 Dec 2026, about 15:35 +06, from the public repository https://github.com/abdullah-al-siyam/aci-iot2023
(anonymous read-only clone, no credentials).

## Public record

- Tag `eim-v3-freeze` points to commit `75b2a527f10156c05c929b836b29415cc1c854bd`, committed 2026-11-28 17:28:00 +0600.
- `eim-v3-preregistration/README_FREEZE.md` in that commit: "Frozen: 2026-11-28T11:17:08Z (UTC)", manifest
  `eim/PREREGISTRATION_v3.sha256` with SHA-256 `488b0af2cc8ab17b058b475445c0cfdbd305763998f52cd3091563da76b13f38`,
  and the statement that no v3 run on study data was made before the record was published.
- The manifest in that commit lists, among others:

| File | SHA-256 in the v3 manifest (28 Nov 2026) |
|---|---|
| src/mutation.py | e5f79fe8345f2d277845fc0f63409ad775e482bc7bfeda9869a0234057dcf042 |
| src/common.py | 1ba434e6d09580230bae2b1dd90c0d5a54341d05d02692fb1da33436c4c2ff75 |
| pcap_val/extractor.py | c1e1343ac8f778f65854710140a4a3adf8ae36c39115ceb0cac8acb334c7e51e |
| pcap_val/validate_mutator.py | d2288c0149950cea4e6e3fd33d576e2e7441e7788dbb3c01593063f379892784 |

## Today's files

The SHA-256 of each of these four files in the current workspace is identical to the value above (checked
10 Dec 2026). The files committed in `75b2a527` under `eim-v3-preregistration/` also hash to the same values.

## What this shows and what it does not

- Shows: the v2 mutation model (`src/mutation.py`) and the packet validation code were fixed, and publicly hashed,
  before any EIM v3 result on ACI-IoT-2023 or ASEADOS-SDN-IoT existed (v3 code refuses to run on study data before its
  manifest verifies), and they have not changed since.
- Does not show: the earlier date of 17 Nov 2026 (workspace file dates only); anything about `src/attacks.py`, which
  is not in the public record (it searches over knobs and encodes no extractor relation; it is hashed in the bridge
  freeze); or what the team learnt from inspecting the v3 rule lists.

## How to repeat

```
git clone https://github.com/abdullah-al-siyam/aci-iot2023 && cd aci-iot2023
git rev-list -n1 eim-v3-freeze
git show eim-v3-freeze:eim-v3-preregistration/eim/PREREGISTRATION_v3.sha256 | grep -E "mutation|common|pcap_val"
sha256sum <workspace>/src/mutation.py <workspace>/src/common.py <workspace>/pcap_val/extractor.py <workspace>/pcap_val/validate_mutator.py
```

This check is repeated, and its output saved, at the bridge freeze.
