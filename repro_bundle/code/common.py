"""Shared schema, paths and helpers for the RAED-NIDS study.

Both datasets were produced with CICFlowMeter and share the same 83-column
layout (different spellings). We map them positionally to one canonical schema
so that cleaning, the traffic-mutation model and cross-dataset experiments
use exactly the same feature names.
"""
import os, json, random
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_RAW = os.path.join(ROOT, "data", "raw")
DATA_CLEAN = os.path.join(ROOT, "data", "clean")
RESULTS = os.path.join(ROOT, "results")
FIGS = os.path.join(ROOT, "figures")
for _d in (DATA_CLEAN, RESULTS, FIGS):
    os.makedirs(_d, exist_ok=True)

CANON = [
    "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp",
    "flow_duration", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes",
    "fwd_len_max", "fwd_len_min", "fwd_len_mean", "fwd_len_std",
    "bwd_len_max", "bwd_len_min", "bwd_len_mean", "bwd_len_std",
    "flow_byts_s", "flow_pkts_s",
    "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min",
    "fwd_iat_tot", "fwd_iat_mean", "fwd_iat_std", "fwd_iat_max", "fwd_iat_min",
    "bwd_iat_tot", "bwd_iat_mean", "bwd_iat_std", "bwd_iat_max", "bwd_iat_min",
    "fwd_psh", "bwd_psh", "fwd_urg", "bwd_urg", "fwd_hdr_len", "bwd_hdr_len",
    "fwd_pkts_s", "bwd_pkts_s",
    "pkt_len_min", "pkt_len_max", "pkt_len_mean", "pkt_len_std", "pkt_len_var",
    "fin_cnt", "syn_cnt", "rst_cnt", "psh_cnt", "ack_cnt", "urg_cnt", "cwr_cnt", "ece_cnt",
    "down_up_ratio", "pkt_size_avg", "fwd_seg_avg", "bwd_seg_avg",
    "fwd_byts_blk", "fwd_pkts_blk", "fwd_blk_rate", "bwd_byts_blk", "bwd_pkts_blk", "bwd_blk_rate",
    "subflow_fwd_pkts", "subflow_fwd_byts", "subflow_bwd_pkts", "subflow_bwd_byts",
    "init_fwd_win", "init_bwd_win", "fwd_act_data_pkts", "fwd_seg_min",
    "active_mean", "active_std", "active_max", "active_min",
    "idle_mean", "idle_std", "idle_max", "idle_min",
]
assert len(CANON) == 83, len(CANON)

META = ["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp"]
# Identifiers are never model inputs (Arp et al. 2022, pitfall P4 "spurious correlations").
# dst_port / protocol are kept only for the shortcut audit + ablation.
CANDIDATE_FEATURES = [c for c in CANON if c not in META]

# ---- Feature roles for the realistic threat model -------------------------
# Forward direction = attacker -> victim; the attacker controls packet sizes
# (padding), number of packets (injecting dummy packets) and timing (delays).
# Backward direction = victim/server responses: NOT attacker-controllable.
FWD_SIZE = ["fwd_bytes", "fwd_len_max", "fwd_len_min", "fwd_len_mean", "fwd_len_std",
            "fwd_seg_avg", "subflow_fwd_byts"]
FWD_COUNT = ["fwd_pkts", "subflow_fwd_pkts", "fwd_act_data_pkts", "fwd_hdr_len"]
TIMING = ["flow_duration", "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min",
          "fwd_iat_tot", "fwd_iat_mean", "fwd_iat_std", "fwd_iat_max", "fwd_iat_min",
          "active_mean", "active_std", "active_max", "active_min",
          "idle_mean", "idle_std", "idle_max", "idle_min"]
RATES = ["flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s"]
DERIVED_MIX = ["pkt_len_min", "pkt_len_max", "pkt_len_mean", "pkt_len_std", "pkt_len_var",
               "pkt_size_avg", "down_up_ratio"]
# everything attacker can influence (directly or through dependencies)
MUTABLE = set(FWD_SIZE + FWD_COUNT + TIMING + RATES + DERIVED_MIX)


def seed_everything(seed: int):
    random.seed(seed); np.random.seed(seed)
    try:
        import torch
        torch.manual_seed(seed)
    except Exception:
        pass


def save_json(obj, path):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, default=lambda o: o.item() if hasattr(o, "item") else str(o))


def load_json(path):
    with open(path) as f:
        return json.load(f)
