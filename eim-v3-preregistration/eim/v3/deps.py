"""Repository-internal import closure of the v3 entry points (used by freeze.py and test_negative.py).

Walks the AST of each entry module, follows every `import` / `from ... import` (including ones inside functions)
that resolves to a file in this repository (packages eim, src, pcap_val), and adds the package __init__.py files that
Python executes on the way. Third-party modules (numpy, pandas, scapy, sympy, ...) are recorded separately as names.

  python3 -m eim.v3.deps
"""
import os, ast, sys, json
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ENTRIES = ["eim/v3/run_v3.py", "eim/v3/lab_v3.py", "eim/v3/freeze.py", "eim/v3/export_baselines.py", "eim/v3/score_baselines.py", "eim/v3/test_synthetic.py", "eim/v3/test_negative.py"]
INTERNAL = ("eim", "src", "pcap_val")


def _module_file(mod, root):
    base = os.path.join(root, *mod.split("."))
    for p in (base + ".py", os.path.join(base, "__init__.py")):
        if os.path.exists(p): return os.path.relpath(p, root)
    return None


def _inits(rel, root):
    """__init__.py of every package on the path to rel (executed on import)."""
    out, parts = [], rel.split(os.sep)[:-1]
    for i in range(1, len(parts) + 1):
        p = os.path.join(*parts[:i], "__init__.py")
        if os.path.exists(os.path.join(root, p)): out.append(p)
    return out


def closure(root=ROOT, entries=ENTRIES):
    files, external, todo = set(), set(), list(entries)
    while todo:
        rel = todo.pop()
        if rel in files: continue
        files.add(rel); todo += _inits(rel, root)
        pkg = os.path.dirname(rel).replace(os.sep, ".")
        tree = ast.parse(open(os.path.join(root, rel)).read())
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:                                    # relative import
                    base = pkg.split(".")[: len(pkg.split(".")) - node.level + 1]
                    m = ".".join(base + ([node.module] if node.module else []))
                else:
                    m = node.module
                mods = [m] + [f"{m}.{a.name}" for a in node.names]   # `from eim import mine` -> eim.mine
            for m in mods:
                if m.split(".")[0] in INTERNAL:
                    f = _module_file(m, root)
                    if f and f not in files: todo.append(f)
                else:
                    external.add(m.split(".")[0])
    return sorted(files), sorted(external - set(sys.builtin_module_names) - {"__future__"})


if __name__ == "__main__":
    f, e = closure()
    print(json.dumps(dict(internal=f, external=e), indent=1))
