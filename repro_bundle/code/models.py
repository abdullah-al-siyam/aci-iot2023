"""Model zoo: classical baselines, modern GBDTs, deep tabular nets and an
E-GraphSAGE-style GNN. All models expose predict_proba(X_raw[, meta]) on RAW
(unscaled) flow features so every attack/defence treats them identically."""
import time, math
import numpy as np
import torch, torch.nn as nn, torch.nn.functional as F
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight
import xgboost as xgb, lightgbm as lgb

torch.set_num_threads(2)


# --------------------------------------------------------------- classical
class SkModel:
    needs_meta = False
    differentiable = False

    def __init__(self, name, scaler, n_classes, seed):
        self.name, self.scaler, self.k, self.seed = name, scaler, n_classes, seed

    def fit(self, X, y, Xv=None, yv=None, sample_weight=None):
        Z = self.scaler.transform(X)
        sw = compute_sample_weight("balanced", y) if sample_weight is None else sample_weight
        if self.name == "LR":
            self.m = LogisticRegression(max_iter=300, C=1.0, random_state=self.seed)
            self.m.fit(Z, y, sample_weight=sw)
        elif self.name == "RF":
            self.m = RandomForestClassifier(n_estimators=100, max_depth=30, min_samples_leaf=2,
                                            class_weight="balanced_subsample", n_jobs=2, random_state=self.seed)
            self.m.fit(Z, y)
        elif self.name == "XGB":
            self.m = xgb.XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, subsample=0.9,
                                       colsample_bytree=0.9, tree_method="hist", n_jobs=2, random_state=self.seed,
                                       objective="multi:softprob" if self.k > 2 else "binary:logistic",
                                       eval_metric="mlogloss" if self.k > 2 else "logloss")
            self.m.fit(Z, y, sample_weight=sw, eval_set=[(self.scaler.transform(Xv), yv)] if Xv is not None else None, verbose=False)
        elif self.name == "LGBM":
            # min_child_samples/reg_lambda: with 'balanced' weights a tiny class (ACI UDP Flood, 398 train rows)
            # otherwise makes LightGBM's multiclass boosting diverge (train macro-F1 0.06 observed).
            self.m = lgb.LGBMClassifier(n_estimators=300, num_leaves=63, learning_rate=0.1, subsample=0.9,
                                        subsample_freq=1, colsample_bytree=0.9, n_jobs=2, random_state=self.seed,
                                        class_weight="balanced", min_child_samples=50, reg_lambda=1.0, verbose=-1)
            self.m.fit(Z, y)
        return self

    def predict_proba(self, X, meta=None):
        p = self.m.predict_proba(self.scaler.transform(X))
        if p.shape[1] < self.k:  # class absent in training (should not happen) -> pad
            full = np.zeros((len(X), self.k)); full[:, self.m.classes_] = p; p = full
        return p


# --------------------------------------------------------------- deep tabular
class TorchScaler(nn.Module):
    def __init__(self, scaler):
        super().__init__()
        self.register_buffer("mu", torch.tensor(scaler.mu, dtype=torch.float32))
        self.register_buffer("sd", torch.tensor(scaler.sd, dtype=torch.float32))

    def forward(self, x):  # raw -> scaled, differentiable
        z = torch.sign(x) * torch.log1p(torch.abs(x))
        return (z - self.mu) / self.sd


class MLPNet(nn.Module):
    def __init__(self, d, k, h=256, p=0.2):
        super().__init__()
        self.f = nn.Sequential(nn.Linear(d, h), nn.BatchNorm1d(h), nn.ReLU(), nn.Dropout(p),
                               nn.Linear(h, h), nn.BatchNorm1d(h), nn.ReLU(), nn.Dropout(p),
                               nn.Linear(h, 128), nn.ReLU(), nn.Linear(128, k))

    def forward(self, z):
        return self.f(z)


class CNN1D(nn.Module):
    def __init__(self, d, k):
        super().__init__()
        self.c = nn.Sequential(nn.Conv1d(1, 32, 3, padding=1), nn.BatchNorm1d(32), nn.ReLU(),
                               nn.Conv1d(32, 64, 3, padding=1), nn.BatchNorm1d(64), nn.ReLU(),
                               nn.AdaptiveMaxPool1d(8))
        self.h = nn.Sequential(nn.Flatten(), nn.Linear(64 * 8, 128), nn.ReLU(), nn.Dropout(0.2), nn.Linear(128, k))

    def forward(self, z):
        return self.h(self.c(z.unsqueeze(1)))


class FTTransformer(nn.Module):
    """Gorishniy et al. (NeurIPS 2021) feature-tokenizer transformer, small CPU config."""
    def __init__(self, d, k, dim=32, layers=2, heads=4):
        super().__init__()
        self.W = nn.Parameter(torch.randn(d, dim) * 0.02); self.B = nn.Parameter(torch.zeros(d, dim))
        self.cls = nn.Parameter(torch.zeros(1, 1, dim))
        enc = nn.TransformerEncoderLayer(dim, heads, dim * 2, dropout=0.1, batch_first=True, norm_first=True)
        self.t = nn.TransformerEncoder(enc, layers)
        self.o = nn.Sequential(nn.LayerNorm(dim), nn.ReLU(), nn.Linear(dim, k))

    def forward(self, z):
        tok = z.unsqueeze(-1) * self.W + self.B
        tok = torch.cat([self.cls.expand(len(z), -1, -1), tok], 1)
        return self.o(self.t(tok)[:, 0])


class TorchModel:
    needs_meta = False
    differentiable = True
    ARCH = {"MLP": MLPNet, "CNN1D": CNN1D, "FTT": FTTransformer}
    EPOCHS = {"MLP": 20, "CNN1D": 15, "FTT": 6}
    BATCH = {"MLP": 512, "CNN1D": 512, "FTT": 1024}

    def __init__(self, name, scaler, n_classes, seed, d):
        self.name, self.k, self.seed = name, n_classes, seed
        torch.manual_seed(seed)
        self.pre = TorchScaler(scaler)
        self.net = self.ARCH[name](d, n_classes)

    def logits_raw(self, x_raw_t):
        return self.net(self.pre(x_raw_t))

    def fit(self, X, y, Xv=None, yv=None, sample_weight=None, epochs=None, lr=2e-3, extra=None):
        g = torch.Generator().manual_seed(self.seed)
        Xt = torch.tensor(X, dtype=torch.float32); yt = torch.tensor(y, dtype=torch.long)
        cw = compute_sample_weight("balanced", y)
        w = torch.tensor(cw, dtype=torch.float32) if sample_weight is None else torch.tensor(sample_weight, dtype=torch.float32)
        opt = torch.optim.AdamW(self.net.parameters(), lr=lr, weight_decay=1e-4)
        E = epochs or self.EPOCHS[self.name]
        B = self.BATCH[self.name]
        sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=lr, total_steps=E * math.ceil(len(X) / B) + 1)
        best, best_state = -1, None
        for ep in range(E):
            self.net.train(); perm = torch.randperm(len(X), generator=g)
            for i in range(0, len(X), B):
                b = perm[i:i + B]
                if len(b) < 2: continue
                xb = Xt[b]
                if extra is not None:   # hook for adversarial / augmentation training
                    xb = extra(xb, yt[b], self)
                    self.net.train()
                loss = (F.cross_entropy(self.logits_raw(xb), yt[b], reduction="none") * w[b]).mean()
                opt.zero_grad(); loss.backward(); opt.step(); sched.step()
            if Xv is not None:
                from sklearn.metrics import f1_score
                f = f1_score(yv, self.predict_proba(Xv).argmax(1), average="macro")
                if f > best:
                    best = f; best_state = {k: v.clone() for k, v in self.net.state_dict().items()}
        if best_state is not None:
            self.net.load_state_dict(best_state)
        return self

    @torch.no_grad()
    def predict_proba(self, X, meta=None):
        self.net.eval(); out = []
        for i in range(0, len(X), 4096):
            out.append(F.softmax(self.logits_raw(torch.tensor(X[i:i + 4096], dtype=torch.float32)), 1).numpy())
        return np.concatenate(out)


# --------------------------------------------------------------- GNN
class EGraphSAGE(nn.Module):
    """Lo et al. 2022 (IEEE NOMS) E-GraphSAGE: flows = edges, hosts = nodes;
    node embeddings aggregate incident edge features; edge = [h_u || h_v || e]."""
    def __init__(self, d, k, h=64):
        super().__init__()
        self.l1 = nn.Linear(d + 1, h); self.l2 = nn.Linear(2 * h, h)
        self.out = nn.Sequential(nn.Linear(2 * h + d, 128), nn.ReLU(), nn.Dropout(0.2), nn.Linear(128, k))
        self.h = h

    def forward(self, e, src, dst, n):
        # layer 1: node <- mean of incident edge features (both directions) + degree
        ones = torch.ones(len(e), 1)
        ef = torch.cat([e, ones], 1)
        agg = torch.zeros(n, ef.shape[1]).index_add_(0, src, ef).index_add_(0, dst, ef)
        deg = torch.zeros(n).index_add_(0, src, torch.ones(len(e))).index_add_(0, dst, torch.ones(len(e))).clamp(min=1)
        x1 = agg / deg[:, None]
        x1[:, -1] = torch.log1p(deg)
        h1 = F.relu(self.l1(x1))
        # layer 2: GraphSAGE mean over neighbours + self
        nb = torch.zeros(n, self.h).index_add_(0, src, h1[dst]).index_add_(0, dst, h1[src]) / deg[:, None]
        h2 = F.relu(self.l2(torch.cat([h1, nb], 1)))
        return self.out(torch.cat([h2[src], h2[dst], e], 1))


class GNNModel:
    needs_meta = True
    differentiable = True
    WIN = 2048

    def __init__(self, name, scaler, n_classes, seed, d):
        self.name, self.k, self.seed = name, n_classes, seed
        torch.manual_seed(seed)
        self.pre = TorchScaler(scaler); self.net = EGraphSAGE(d, n_classes)

    @staticmethod
    def windows(meta):
        """meta: dict with 'src','dst' integer host ids (time-sorted). Returns list of index arrays."""
        n = len(meta["src"]); return [np.arange(i, min(n, i + GNNModel.WIN)) for i in range(0, n, GNNModel.WIN)]

    def _graph(self, meta, idx):
        s, d = meta["src"][idx], meta["dst"][idx]
        u, inv = np.unique(np.concatenate([s, d]), return_inverse=True)
        return torch.tensor(inv[:len(idx)]), torch.tensor(inv[len(idx):]), len(u)

    def logits_raw_window(self, x_raw_t, meta, idx):
        s, d, n = self._graph(meta, idx)
        return self.net(self.pre(x_raw_t), s, d, n)

    def fit(self, X, y, Xv=None, yv=None, meta=None, meta_v=None, epochs=15, lr=2e-3, sample_weight=None):
        cw = torch.tensor(compute_sample_weight("balanced", y), dtype=torch.float32)
        opt = torch.optim.AdamW(self.net.parameters(), lr=lr, weight_decay=1e-4)
        Xt = torch.tensor(X, dtype=torch.float32); yt = torch.tensor(y)
        wins = self.windows(meta); rng = np.random.default_rng(self.seed)
        best, best_state = -1, None
        from sklearn.metrics import f1_score
        for ep in range(epochs):
            self.net.train()
            for wi in rng.permutation(len(wins)):
                idx = wins[wi]
                loss = (F.cross_entropy(self.logits_raw_window(Xt[idx], meta, idx), yt[idx], reduction="none") * cw[idx]).mean()
                opt.zero_grad(); loss.backward(); opt.step()
            if Xv is not None:
                f = f1_score(yv, self.predict_proba(Xv, meta_v).argmax(1), average="macro")
                if f > best:
                    best = f; best_state = {k: v.clone() for k, v in self.net.state_dict().items()}
        if best_state is not None:
            self.net.load_state_dict(best_state)
        return self

    @torch.no_grad()
    def predict_proba(self, X, meta=None):
        self.net.eval(); Xt = torch.tensor(X, dtype=torch.float32)
        out = np.zeros((len(X), self.k))
        for idx in self.windows(meta):
            out[idx] = F.softmax(self.logits_raw_window(Xt[idx], meta, idx), 1).numpy()
        return out


def build(name, scaler, n_classes, seed, d):
    if name in ("LR", "RF", "XGB", "LGBM"):
        return SkModel(name, scaler, n_classes, seed)
    if name in ("MLP", "CNN1D", "FTT"):
        return TorchModel(name, scaler, n_classes, seed, d)
    if name == "GNN":
        return GNNModel(name, scaler, n_classes, seed, d)
    raise ValueError(name)


ALL_MODELS = ["LR", "RF", "XGB", "LGBM", "MLP", "CNN1D", "FTT", "GNN"]
