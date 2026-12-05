"""v5 data: CIC-IDS2017 MachineLearningCSV day file (CICFlowMeter, 2017 build), mapped to the canonical feature names
used for ACI / CSE-2018 and split exactly as eim.mine.load (seeded permutation, halves, N_DISC cap). Only the header
row was read before the v5 freeze (to write this map). The file has "Fwd Header Length" twice; the second copy is kept
as fwd_hdr_len_2 (a known duplicate column of this build)."""
import os, sys
import numpy as np, pandas as pd
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from eim import mine as MN

CIC17 = os.path.join(ROOT, "data", "raw", "CIC-IDS2017", "Friday-WorkingHours-Morning.pcap_ISCX.csv")
RENAME = {
    "destination_port": "dst_port", "total_fwd_packets": "fwd_pkts", "total_backward_packets": "bwd_pkts",
    "total_length_of_fwd_packets": "fwd_bytes", "total_length_of_bwd_packets": "bwd_bytes",
    "fwd_packet_length_max": "fwd_len_max", "fwd_packet_length_min": "fwd_len_min", "fwd_packet_length_mean": "fwd_len_mean",
    "fwd_packet_length_std": "fwd_len_std", "bwd_packet_length_max": "bwd_len_max", "bwd_packet_length_min": "bwd_len_min",
    "bwd_packet_length_mean": "bwd_len_mean", "bwd_packet_length_std": "bwd_len_std", "flow_bytes_s": "flow_byts_s",
    "flow_packets_s": "flow_pkts_s", "fwd_iat_total": "fwd_iat_tot", "bwd_iat_total": "bwd_iat_tot",
    "fwd_psh_flags": "fwd_psh", "bwd_psh_flags": "bwd_psh", "fwd_urg_flags": "fwd_urg", "bwd_urg_flags": "bwd_urg",
    "fwd_header_length": "fwd_hdr_len", "bwd_header_length": "bwd_hdr_len", "fwd_packets_s": "fwd_pkts_s",
    "bwd_packets_s": "bwd_pkts_s", "min_packet_length": "pkt_len_min", "max_packet_length": "pkt_len_max",
    "packet_length_mean": "pkt_len_mean", "packet_length_std": "pkt_len_std", "packet_length_variance": "pkt_len_var",
    "fin_flag_count": "fin_cnt", "syn_flag_count": "syn_cnt", "rst_flag_count": "rst_cnt", "psh_flag_count": "psh_cnt",
    "ack_flag_count": "ack_cnt", "urg_flag_count": "urg_cnt", "cwe_flag_count": "cwr_cnt", "ece_flag_count": "ece_cnt",
    "average_packet_size": "pkt_size_avg", "avg_fwd_segment_size": "fwd_seg_avg", "avg_bwd_segment_size": "bwd_seg_avg",
    "fwd_avg_bytes_bulk": "fwd_byts_blk", "fwd_avg_packets_bulk": "fwd_pkts_blk", "fwd_avg_bulk_rate": "fwd_blk_rate",
    "bwd_avg_bytes_bulk": "bwd_byts_blk", "bwd_avg_packets_bulk": "bwd_pkts_blk", "bwd_avg_bulk_rate": "bwd_blk_rate",
    "subflow_fwd_packets": "subflow_fwd_pkts", "subflow_fwd_bytes": "subflow_fwd_byts",
    "subflow_bwd_packets": "subflow_bwd_pkts", "subflow_bwd_bytes": "subflow_bwd_byts",
    "init_win_bytes_forward": "init_fwd_win", "init_win_bytes_backward": "init_bwd_win",
    "act_data_pkt_fwd": "fwd_act_data_pkts", "min_seg_size_forward": "fwd_seg_min"}


def read_cic17(path=CIC17):
    df = pd.read_csv(path, low_memory=False, dtype=str)
    cols, seen = [], set()
    for c in df.columns:
        n = RENAME.get(MN._norm(c), MN._norm(c))
        if n in seen: n = n + "_2"
        seen.add(n); cols.append(n)
    df.columns = cols
    df = df.drop(columns=[c for c in df.columns if c in MN.DROP or c == "label"])
    return df.apply(pd.to_numeric, errors="coerce")


def load(ds, seed=0):
    if ds != "cic2017": raise SystemExit(f"unknown v5 dataset {ds}")
    df = read_cic17()
    F = [c for c in df.columns if pd.api.types.is_numeric_dtype(df[c])]
    X = df[F].to_numpy(np.float64); X = X[np.isfinite(X).all(1)]
    rng = np.random.default_rng(seed); idx = rng.permutation(len(X)); h = len(X) // 2
    disc, hold = X[idx[:h]], X[idx[h:]]
    disc = disc[rng.choice(len(disc), min(MN.N_DISC, len(disc)), replace=False)]
    hold = hold[rng.choice(len(hold), min(MN.N_DISC, len(hold)), replace=False)]
    return F, disc, hold
