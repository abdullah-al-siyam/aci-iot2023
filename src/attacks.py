"""Evasion attacks.

Threat model (Espindola et al. 2026 5-axis taxonomy):
  surface   : network-level (problem-space packets) vs feature-level (baseline)
  phase     : inference
  access    : external attacker controlling only its own (forward) traffic
  knowledge : black-box (score / hard-label queries) and white-box (upper bound)
  goal      : integrity - evasion (malicious flow classified as Benign)

Attacks implemented
  FS-PGD   : unconstrained feature-space PGD (L_inf in scaled space). The
             'textbook' attack used by most prior work - reported to show how
             unrealistic (invalid) its adversarial flows are.
  PS-BB    : problem-space black-box score-based random/greedy search over the
             mutation knobs (pad, k, alpha) - realistic, model agnostic.
  PS-WB    : problem-space white-box PGD on the knobs through the
             differentiable Mutator (strongest realistic attack on DNN/GNN).
  PS-TR    : transfer of PS-WB examples crafted on a surrogate MLP.
"""
import numpy as np, torch, torch.nn.functional as F
from .mutation import Mutator, limits, knob_limits, EXTRA_FLAGS


def _proba(model, X, meta):
    return model.predict_proba(X, meta)


def _meta_sub(meta, idx):
    return None if meta is None else {k: v[idx] for k, v in meta.items()}


# ---------------------------------------------------------------- FS-PGD
def fs_pgd(model, X, y, eps=0.3, steps=20):
    """Untargeted->Benign targeted PGD in the model's scaled space (DNN only)."""
    pre = model.pre
    z0 = pre(torch.tensor(X, dtype=torch.float32)).detach()
    z = z0.clone()
    tgt = torch.zeros(len(X), dtype=torch.long)  # push towards Benign
    alpha = eps / 8
    for _ in range(steps):
        z.requires_grad_(True)
        loss = F.cross_entropy(model.net(z), tgt)
        g, = torch.autograd.grad(loss, z)
        z = (z - alpha * g.sign()).detach()
        z = torch.max(torch.min(z, z0 + eps), z0 - eps)
    # back to raw feature space
    Z = z.numpy() * pre.sd.numpy() + pre.mu.numpy()
    return np.sign(Z) * np.expm1(np.abs(Z))


# ---------------------------------------------------------------- problem space
def _knobs_random(L, n_cand, rng):
    """Sample candidate knob settings within per-flow limits L (n,3). Returns (n_cand, n, 3)."""
    u = rng.random((n_cand, L.shape[0], 3)).astype(np.float32)
    u[0] = 1.0  # always try the max-effort corner first
    pad = np.floor(u[..., 0] * L[None, :, 0])  # whole bytes (physically realisable)
    k = np.floor(u[..., 1] * (L[None, :, 1] + 1)).clip(max=L[None, :, 1])
    alpha = 1.0 + u[..., 2] * (L[None, :, 2] - 1.0)
    return np.stack([pad, k, alpha], -1)


def ps_blackbox(model, X, cls_names, budget, meta=None, queries=40, dummy_size=0.0, seed=0, flag_capable=False):
    """Score-based black-box search: for each flow, keep the knob setting with the
    highest P(Benign); stop early once the flow is classified Benign.
    flag_capable: the attacker may also set PSH/URG/ECE/CWR on its (insertion) dummy
    packets - a stronger attacker that targets flag-count features.
    Returns adversarial X, success mask, knobs used, #queries used."""
    rng = np.random.default_rng(seed)
    M = Mutator(model_features(model, X))
    L = knob_limits(cls_names, budget, X, model_features(model, X), dummy_size)
    Xt = torch.tensor(X, dtype=torch.float64)
    best_X = X.copy(); best_p = _proba(model, X, meta)[:, 0]
    pred0 = _proba(model, X, meta).argmax(1)
    succ = pred0 == 0
    used = np.zeros(len(X), dtype=int); best_k = np.zeros((len(X), 3), dtype=np.float32); best_k[:, 2] = 1
    rounds = max(1, queries // 8)
    cand = _knobs_random(L, rounds * 8, rng)
    if flag_capable:
        fl_c = (rng.random((rounds * 8, len(X), len(EXTRA_FLAGS))) < 0.5).astype(np.float64); fl_c[0] = 1.0
    for q in range(rounds * 8):
        active = ~succ
        if not active.any():
            break
        kn = torch.tensor(cand[q])
        fl = {f: torch.tensor(fl_c[q][:, j]) for j, f in enumerate(EXTRA_FLAGS)} if flag_capable else None
        Xm = M.apply(Xt, kn[:, 0].double(), kn[:, 1].double(), kn[:, 2].double(), dummy_size=dummy_size, dummy_flags=fl).numpy()
        Xq = np.where(active[:, None], Xm, best_X)
        p = _proba(model, Xq, meta)
        pb = p[:, 0]; is_ben = p.argmax(1) == 0
        used[active] += 1
        improve = active & (pb > best_p)
        best_X[improve] = Xm[improve]; best_p[improve] = pb[improve]; best_k[improve] = cand[q][improve]
        newly = active & is_ben
        best_X[newly] = Xm[newly]; best_k[newly] = cand[q][newly]; succ |= newly
    return best_X, succ, best_k, used


def ps_whitebox(model, X, cls_names, budget, meta=None, steps=50, dummy_size=0.0, inits=(0.5, 0.9, 0.1)):
    """PGD (Adam) over the continuous knobs (pad, k, alpha) through the
    differentiable Mutator, several initialisations; after every step the
    rounded (physically realisable) knob setting is checked and the first
    successful one kept (standard best-of-iterates evaluation)."""
    M = Mutator(model_features(model, X))
    L = torch.tensor(knob_limits(cls_names, budget, X, model_features(model, X), dummy_size), dtype=torch.float64)
    Xt = torch.tensor(X, dtype=torch.float64)
    tgt = torch.zeros(len(X), dtype=torch.long)
    is_gnn = hasattr(model, "logits_raw_window")
    best_X = X.copy(); succ = np.zeros(len(X), bool); best_k = np.tile([0, 0, 1.0], (len(X), 1))

    def knobs(u, hard=False):
        sg = torch.sigmoid((u - 0.5) * 6)
        k = sg[:, 1] * L[:, 1]; pad = sg[:, 0] * L[:, 0]
        return (torch.floor(pad) if hard else pad), (torch.round(k) if hard else k), 1 + sg[:, 2] * (L[:, 2] - 1)

    for init in inits:
        u = torch.full((len(X), 3), init, dtype=torch.float64, requires_grad=True)
        opt = torch.optim.Adam([u], lr=0.15)
        for _ in range(steps):
            pad, k, alpha = knobs(u)
            Xm = M.apply(Xt, pad, k, alpha, dummy_size=dummy_size).float()
            if is_gnn:
                model.net.eval(); loss = 0
                for idx in model.windows(meta):
                    loss = loss + F.cross_entropy(model.logits_raw_window(Xm[idx], meta, idx), tgt[idx], reduction="sum")
                loss = loss / len(X)
            else:
                model.net.eval(); loss = F.cross_entropy(model.logits_raw(Xm), tgt)
            opt.zero_grad(); loss.backward(); opt.step()
            with torch.no_grad():
                pad, k, alpha = knobs(u, hard=True)
                Xh = M.apply(Xt, pad, k, alpha, dummy_size=dummy_size).numpy()
            ok = (_proba(model, Xh, meta).argmax(1) == 0) & ~succ
            best_X[ok] = Xh[ok]; succ |= ok
            best_k[ok] = torch.stack([pad, k, alpha], 1).numpy()[ok]
            if succ.all():
                break
    return best_X, succ, best_k


def model_features(model, X):
    return model._features


def cost(knobs, X, features):
    """Attacker cost: extra forward bytes and relative slow-down."""
    f = {n: i for i, n in enumerate(features)}
    nf = X[:, f["fwd_pkts"]]
    bytes_added = knobs[:, 0] * nf + 0 * knobs[:, 1]
    return {"mean_pad_bytes": float(knobs[:, 0].mean()), "mean_dummy_pkts": float(knobs[:, 1].mean()),
            "mean_slowdown": float(knobs[:, 2].mean()), "mean_bytes_added_per_flow": float(bytes_added.mean())}
