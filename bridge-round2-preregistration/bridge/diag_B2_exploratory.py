"""EXPLORATORY diagnostic after the study run (not part of the frozen pipeline): regenerates PS-WB high vs MLP on the
E3 pool and prints the calibrated rules behind the B2 failures with example source/output rows. Usage: python bridge/diag_B2_exploratory.py <ds>"""
import sys, json, numpy as np; sys.path.insert(0,'.')
import torch; torch.set_num_threads(1)
from bridge import amend_A1; amend_A1.apply()
from src.data import load; from src.run_adv import load_model
from bridge import study as STY
from bridge.rules import Rule
from src.attacks import ps_whitebox, ps_blackbox
ds=sys.argv[1]
D=load(ds,"temporal"); F=D["features"]; names=D["classes"]; Xte,yte,_=D["test"]
Xa,ya=STY.attack_pool(Xte,yte,0); na=[names[c] for c in ya]
mlp=load_model(ds,"MLP",F)
Xw=ps_whitebox(mlp,Xa,na,"high")[0]
r=json.load(open(f"bridge/run_out/results_{ds}.json"))
c=r["scores"]["primary R_cal"]["B2 T2 PS-WB high vs MLP"]["claim_A"]
ch=np.abs(Xw-Xa)>1e-9*np.maximum(1,np.abs(Xa)); keep=ch.any(1)
# rules responsible, counted by violating changed rows
rows=[]
for line in c["responsible_rules"]:
    rid=[k for k,v in r["step_D"]["rules"].items() if v["rule"]==line][0]; rv=r["step_D"]["rules"][rid]
    R_=Rule(line, tuple(rv["condition"]) if rv["condition"] else None, rv["type"], F, 0)
    a,v=R_.evaluate(Xw); a0,v0=R_.evaluate(Xa)
    rows.append((int((v&keep).sum()), line))
rows.sort(reverse=True); print(ds, "PS-WB high changed", int(keep.sum()), "top responsible rules:"); [print(" ",x) for x in rows[:8]]
top=rows[0][1]; rv=[v for v in r["step_D"]["rules"].values() if v["rule"]==top][0]
R_=Rule(top, tuple(rv["condition"]) if rv["condition"] else None, rv["type"], F, 0); a,v=R_.evaluate(Xw)
idx=np.where(v&keep)[0][:3]
cols=[f for f in R_.vars]+[f for f in ("fwd_pkts","bwd_pkts","fwd_bytes","bwd_bytes","pkt_size_avg","pkt_len_mean","pkt_len_std","pkt_len_max","pkt_len_min") if f in F and f not in R_.vars]
for i in idx:
    print(" class", na[i]); print("   src:", {f: round(float(Xa[i,F.index(f)]),3) for f in cols}); print("   out:", {f: round(float(Xw[i,F.index(f)]),3) for f in cols})
