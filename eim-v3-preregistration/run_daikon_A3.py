"""Amendment A3 (B2 only, adds --nohierarchy; outputs in baselines/outputs_A3/). Based on A1: run Daikon B1/B2 in the analysis environment (same release, inputs, commands and caps as
eim/v3/kaggle_baselines.ipynb). Usage: python3 eim/out/v3/run_daikon_A1.py <path/to/daikon.jar> [heap_gb]"""
import os, sys, json, glob, time, hashlib, subprocess
import numpy as np
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
IN = os.path.join(ROOT, "eim", "out", "v3", "baselines", "inputs")
OUT = os.path.join(ROOT, "eim", "out", "v3", "baselines", "outputs_A3")
CAP = 6 * 3600


def sha(X): return hashlib.sha256(np.ascontiguousarray(X, dtype=np.float64).tobytes()).hexdigest()


def main(jar, heap):
    meta = json.load(open(os.path.join(IN, "manifest.json")))
    os.makedirs(OUT, exist_ok=True)
    env = dict(jar_sha256=hashlib.sha256(open(jar, "rb").read()).hexdigest(), heap_gb=heap,
               java=subprocess.run(["java", "-version"], capture_output=True, text=True).stderr.strip().splitlines()[-3:],
               started_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    for n, s in sorted(meta["sets"].items()):
        X = np.loadtxt(os.path.join(IN, f"{n}.csv"), delimiter=",", skiprows=1, ndmin=2)
        assert sha(X) == s["sha256"], f"hash mismatch {n}"
        for tag, files in (("B2", [f"{n}_aug.decls", f"{n}_aug.dtrace.gz", f"{n}_aug.spinfo"]),):
            js = os.path.join(OUT, f"{tag}_{n}.json")
            if os.path.exists(js) and json.load(open(js)).get("status") == "ok": continue
            inv = f"/tmp/{tag}_{n}.inv.gz"; t = time.time()
            try:
                subprocess.run(["java", f"-Xmx{heap}g", "-cp", jar, "daikon.Daikon", "--nohierarchy", "--no_text_output", "-o", inv]
                               + [os.path.join(IN, f) for f in files], check=True, timeout=CAP, capture_output=True)
                rt = time.time() - t
                with open(os.path.join(OUT, f"{tag}_{n}.inv.txt"), "w") as f:
                    subprocess.run(["java", f"-Xmx{heap}g", "-cp", jar, "daikon.PrintInvariants", inv], stdout=f, check=True)
                status = "ok"
            except subprocess.TimeoutExpired:
                rt, status = time.time() - t, "did not finish (cap)"
            except subprocess.CalledProcessError as e:
                rt, status = time.time() - t, "error: " + (e.stderr or b"").decode(errors="ignore")[-800:]
            json.dump(dict(set=n, method=tag, status=status, runtime_s=round(rt, 1), amendment="A3", heap_gb=heap),
                      open(js, "w"))
            print(tag, n, status[:60], round(rt, 1), flush=True)
    env["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    json.dump(env, open(os.path.join(OUT, f"environment_daikon_A3_heap{heap}.json"), "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 3)
