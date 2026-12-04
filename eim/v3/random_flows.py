"""Random-flow generator for criterion V3 (lab precision, seed 23). Fixed before any v3 run.

Produces packet records in the format of eim.lab._records (t in us, dir 1 = forward, pay, hdr, flags, win), so the
16 lab extractor variants apply unchanged. Nothing here imitates an attack family: directions, sizes, gaps and
flags are drawn independently, so only rules that the EXTRACTOR imposes can hold on this traffic.
"""
import numpy as np

FLAG_P = {1: 0.05, 2: 0.05, 4: 0.02, 8: 0.30, 16: 0.80, 32: 0.01, 64: 0.01, 128: 0.01}   # FIN SYN RST PSH ACK URG ECE CWR


def gen(seed, n_flows):
    g = np.random.default_rng(seed)
    flows = []
    for _ in range(n_flows):
        tcp = g.random() < 0.7
        n = int(min(200, g.geometric(1 / 8)))
        p_fwd = g.uniform(0.3, 0.9)
        gap_mean = 10 ** g.uniform(1, 6.3)                      # 10 us .. 2 s
        t, recs = 0.0, []
        for j in range(n):
            if j:
                t += g.exponential(gap_mean) + (g.uniform(5e6, 2e7) if g.random() < 0.02 else 0.0)   # occasional idle > 5 s
            d = 1 if j == 0 or g.random() < p_fwd else 0
            pay = 0 if g.random() < 0.3 else int(g.integers(1, 1461))
            if tcp:
                fl = sum(b for b, p in FLAG_P.items() if g.random() < p)
                hdr = 20 + int(g.choice([0, 12, 20])); win = int(g.integers(0, 65536))
            else:
                fl, hdr, win = 0, 8, 0
            recs.append(dict(t=float(round(t)), dir=d, pay=pay, hdr=hdr, flags=fl, win=win))
        flows.append(recs)
    return flows
