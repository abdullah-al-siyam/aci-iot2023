"""v4 scoring (PREREGISTRATION_v4 sec. 5). Equality conventions (std ddof, first-packet duplication, subflow) by the
semantic predicates of eim/v4/semantic.py; order/domain conventions (lab flags, H4, G4, G4b, G5) by the unchanged v3
predicates of eim/v3/eval_reduced_v3.py. The v3 regex predicates are also computed and reported side by side."""
import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim.v4 import semantic as S
from eim.v3 import eval_reduced_v3 as E3


def lab_v4(R, v, F, hold, disc):
    """W1 predicates for one lab variant: {switch=value: True/False/None}."""
    setting = dict(ddof=v["ddof"], dup=v["dup"], subflow=v["subflow"], flags=v["flags"])
    sem, det = S.recovered("lab", F, hold, disc, S.parse(S.eim_relations(R), F), setting)
    res = {f"ddof={v['ddof']}": sem["ddof"], f"dup={v['dup']}": sem["dup"], f"subflow={v['subflow']}": sem["subflow"],
           f"flags={v['flags']}": E3.lab_flags_v3(R, v["flags"])}
    return res, det


def known_v4(ds, R, F, hold, disc):
    """ACI / ASEADOS (re-run, not fresh): H1-H3 semantic, H4 v3."""
    sem, det = S.recovered(ds, F, hold, disc, S.parse(S.eim_relations(R), F))
    h3 = E3.hidden_v3(ds, R, set(R.get("discoverable", [])))
    h4 = next(v for k, v in h3.items() if k.startswith("H4"))
    return {"H1 std ddof=1": sem["ddof"], "H2 first packet twice": sem["dup"], "H3 subflow": sem["subflow"], "H4 flags": h4}, det, h3


def cse_v4(R, F, hold, disc, direct):
    """W3: G1-G3 semantic, G4/G4b/G5 v3; a prediction not confirmed by its direct test is None (not assessable)."""
    sem, det = S.recovered("cse2018", F, hold, disc, S.parse(S.eim_relations(R), F))
    v3 = E3.cse_truth(R, direct)
    out = {"G1 sample std": sem["ddof"] if direct.get("G1") else None,
           "G2 first packet twice": sem["dup"] if direct.get("G2") else None,
           "G3 subflow = totals": sem["subflow"] if direct.get("G3") else None}
    for k, x in v3.items():
        if k.startswith(("G4", "G5")): out[k] = x
    return out, det, v3


def summarize(H):
    return E3.summarize(H)
