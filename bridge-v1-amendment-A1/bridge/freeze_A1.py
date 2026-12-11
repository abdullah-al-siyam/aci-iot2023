"""Writes bridge/FREEZE_MANIFEST_A1.sha256 for Amendment A1: every file of the original manifest (re-hashed; only
bridge/run_bridge.py differs) plus the amendment files, the original manifest and the posting record."""
import os, sys, hashlib
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADD = ["bridge/AMENDMENT_A1.md", "bridge/amend_A1.py", "bridge/AMENDMENT_A1_check.json", "bridge/freeze_A1.py",
       "bridge/FREEZE_MANIFEST.sha256", "bridge/FREEZE_POSTING.md", "bridge/run_out/crash_A1.log"]


def sha(p):
    return hashlib.sha256(open(os.path.join(ROOT, p), "rb").read()).hexdigest()


orig = [l.split(None, 1)[1].strip() for l in open(os.path.join(ROOT, "bridge", "FREEZE_MANIFEST.sha256")) if l.strip()]
changed = [p for p, h in ((l.split(None, 1)[1].strip(), l.split()[0]) for l in open(os.path.join(ROOT, "bridge", "FREEZE_MANIFEST.sha256")) if l.strip()) if sha(p) != h]
entries = sorted(set(orig) | set(ADD))
open(os.path.join(ROOT, "bridge", "FREEZE_MANIFEST_A1.sha256"), "w").write("".join(f"{sha(p)}  {p}\n" for p in entries))
print("files", len(entries), "changed vs original manifest:", changed, "manifest_A1 sha256", sha("bridge/FREEZE_MANIFEST_A1.sha256"))
