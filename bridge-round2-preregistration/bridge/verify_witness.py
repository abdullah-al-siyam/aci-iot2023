"""Separate witness verifier (bridge protocol v1.12-v1.18, section 4, "Witness verification").

Reloads each saved witness (train row + knobs), reruns the frozen v2 Mutator (src/mutation.py, the same function that
produces T2 and T3) and re-checks, without reusing the search code's condition logic:
  (a) r assessable and holding on the source flow x;
  (b) r assessable and broken beyond the admission margin on the output AND on its exact H+ projection;
  (c) the output satisfies every applicable H+ item within its hand tolerance; the projection satisfies H+ under the
      strict rules (floor exact, equalities 1e-9, inequalities and integrality exact); projection moves no feature by
      more than 1e-6 * max(1, |x|) (a feature non-finite in both counts as unchanged); the output is all finite (v1.18).
Every condition is evaluated and logged for every witness; nothing stops at the first failure.
This is a reproducibility check (it reruns the same Mutator), not an independent check of the Mutator's correctness."""
import numpy as np, torch
from src import mutation as mu
from bridge.hplus import HPlus


def _mutate(F, x, w):
    T = lambda a: torch.tensor(np.asarray(a, float), dtype=torch.float64)
    return mu.Mutator(F, version=mu.v2_version()).apply(T(x[None, :]), T([w["pad"]]), T([w["k"]]), T([w["alpha"]]),
                                             dummy_size=T([w["S"]])).numpy()


def check_pair(rule, H, F, x, y):
    """All conditions for one candidate (source row x, output row y), each evaluated and logged."""
    x = np.asarray(x, float).reshape(1, -1); y = np.asarray(y, float).reshape(1, -1); P = H.project(y)
    a0, v0 = rule.evaluate(x)
    hand = {i["id"]: bool(H.item_ok(i, "hand")[0]) for i in H.items(y)}
    strict = {i["id"]: bool(H.item_ok(i, "strict")[0]) for i in H.items(P)}
    with np.errstate(all="ignore"):
        chg = (np.abs(P - y) <= 1e-6 * np.maximum(1.0, np.abs(y))) | (~np.isfinite(P) & ~np.isfinite(y))
    cond = {"a_assessable_on_source": bool(a0[0]), "a_holds_on_source": bool(a0[0] and not v0[0]),
            "output_all_finite": bool(np.isfinite(y).all()),
            "b_breaks_output_beyond_margin": bool(rule.breaks_with_margin(y)[0]),
            "b_breaks_projection_beyond_margin": bool(rule.breaks_with_margin(P)[0]),
            "c_output_hand_Hplus_all": all(hand.values()),
            "c_projection_strict_Hplus_all": all(strict.values()),
            "c_projection_change_le_1e6": bool(chg.all())}
    return dict(rule=rule.line, admitted=all(cond.values()), conditions=cond,
                failed_hand_items=[k for k, v in hand.items() if not v],
                failed_strict_items=[k for k, v in strict.items() if not v],
                moved_features=[F[j] for j in np.where(~chg[0])[0]], projected=P[0])


def verify(witnesses, rules, F, ds, Xtr):
    mu.configure(ds); H = HPlus(F, ds); log = []
    for rid, w in witnesses.items():
        if w is None: continue
        rule = rules[int(rid)]
        r = check_pair(rule, H, F, Xtr[w["train_row"]], _mutate(F, Xtr[w["train_row"]], w))
        r.pop("projected"); r["rule_id"] = int(rid); log.append(r)
    return log
