"""Synthetic flows for the bridge dry-run (protocol v1.12, section 12, step 1).

Uses the P1 packet generator and reference extractor (pcap_val/validate_mutator.py, pcap_val/extractor.py) with FRESH
seeds. The P1 seed (2026) is never used here, so the dry-run never touches the evaluation sets N3, N4, T3 or P1+.
Feature lists come from the ARCADE cleaning audit (results/cleaning_audit_<ds>.json), which holds names only."""
import os, sys, tempfile
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pcap_val import validate_mutator as VM
from src.common import RESULTS, load_json

P1_SEED = 2026
FAMS = list(VM.FAMILY_OF)


def features(ds):
    return load_json(os.path.join(RESULTS, f"cleaning_audit_{ds}.json"))["final_features"]


def gen_flows(seed, n_per_fam):
    """-> (flows, family names, ARCADE class names); deterministic for a given seed."""
    assert seed != P1_SEED, "the P1 seed is reserved for the study run"
    VM.rng = np.random.default_rng(seed)
    flows, fam = [], []
    for j, f in enumerate(FAMS):
        for i in range(n_per_fam):
            flows.append(VM.gen(f, i + 1000 * j)); fam.append(f)
    return flows, fam, [VM.FAMILY_OF[f] for f in fam]


def extract(flows, ds):
    """flows -> X (rows x F of dataset ds), in the order of `flows`. Profile: ASEADOS 'first', ACI 'count'."""
    prof = {"aseados": "first", "aci": "count"}[ds]
    F = features(ds)
    tmp = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False).name
    try:
        VM.write(flows, tmp); d = VM.extract_pcap(tmp, prof)
    finally:
        os.unlink(tmp)
    X = np.array([[d[f.sport].get(c, 0.0) for c in F] for f in flows], dtype=np.float64)
    return F, X
