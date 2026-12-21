"""Deterministic differential diagnostics. No changes to the engine."""
import argparse
from collections import Counter, deque
import ctypes
import json
import math
from pathlib import Path
import random
import struct
import sys
import time

import numpy as np
import scipy
from scipy.linalg import svd
from scipy.spatial.distance import cdist

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from bintra_engine import SubspaceAnalyzer as S, CrossLayerCircuitAnalyzer as C, SafetensorsHandler
from binary_neural_engine import BinaryFormatInspector
from ghidra_pcode_vectorizer import ControlFlowGraphAnalyzer as CFG, PcodeDeobfuscator, PcodeVectorizer
from ghidra_pcode_vectorizer import PcodeFunctionMatcher as Matcher, PcodeSimilarityIndex
from windows_intelligence.managed_arithmetic import _predict

seed = 20261221
results = {}


def check(group, ok, case=None, expected=None, got=None, n=1, failures=None):
    entry = results.setdefault(group, dict(checks=0, failed=0))
    entry["checks"] += n
    if not ok:
        entry["failed"] += 1 if failures is None else failures
        entry.setdefault("first", dict(case=str(case), expected=str(expected), got=str(got)))


def integers():
    rng = random.Random(seed)
    read = bytes.fromhex("02169a2801000000")
    end = bytes.fromhex("28020000002a")
    members = {1: (b"Int32", b"Parse", bytes.fromhex("0001080e")),
               2: (b"Console", b"WriteLine", bytes.fromhex("00010108"))}
    for i in range(8192):
        xs = [-2**31, 2**31-1, -1, 0, 1] + [rng.randrange(-2**31, 2**31) for _ in range(59)]
        code, a, b = read, 1, 0
        for _ in range(6):
            op = rng.choice("+-*~")
            k = rng.randrange(-2**31, 2**31)
            if op == "~":
                a, b = -a, -b
                code += b"\x65"
            else:
                code += b"\x20" + struct.pack("<i", k) + bytes([{"+":88, "-":89, "*":90}[op]])
                if op == "*":
                    a, b = a*k, b*k
                else:
                    b += k if op == "+" else -k
        actual = _predict(code + end, members.get, xs)
        expected = [ctypes.c_int32(a*x+b).value for x in xs]
        check("int32.affine", actual == expected, i, expected, actual,
              len(xs), sum(y != z for y, z in zip(actual, expected)))
    for i in range(256):
        if i == 0x66:
            # Previously rejected. Bitwise NOT now has a defined Int32 result.
            got = _predict(read + bytes([i]) + end, members.get, [1])
            check("int32.complement", got == [-2], hex(i), [-2], got)
            continue
        if i in (0, 0x26, 0x65):
            continue
        try:
            _predict(read + bytes([i]) + end, members.get, [1])
        except (ValueError, struct.error, IndexError):
            ok = True
        else:
            ok = False
        check("int32.invalid_or_unsupported", ok, hex(i), "reject", "accepted")


def gates():
    for name in ["INT_AND", "INT_OR", "INT_XOR", "INT_NEGATE", "BOOL_NEGATE",
                 "BOOL_AND", "BOOL_OR", "BOOL_XOR"]:
        hist = PcodeVectorizer.vectorize_pcode_ops([dict(opcode=name)])["category_histogram"]
        check("logic.class", hist.get("ALU_LOGIC") == 1, name, "ALU_LOGIC", hist)
    for i in range(128):
        x = dict(kind="register", name="a", size=1, repr="a", def_id="a1")
        t = f"t{i}"
        for op in ("INT_XOR", "BOOL_XOR"):
            for mode in ["same", "different", "version", "prefix", "destination", "overwritten", "other_def"]:
                y = x.copy()
                cond = dict(kind="unique", unique_id=i, size=1, repr=t, def_id="p")
                dest = "target"
                if mode == "different":
                    y.update(name="b", repr="b", def_id="b1")
                if mode == "version":
                    y["def_id"] = "a2"
                if mode == "prefix":
                    cond.update(unique_id=i+1000, repr=t+"0", def_id="q")
                if mode == "destination":
                    dest = t
                    cond.update(unique_id=i+1000, repr="unrelated", def_id="q")
                if mode in ("other_def", "overwritten"):
                    cond["def_id"] = "q"
                ops = [dict(opcode=op, inputs=[x,y], op_id="p", output=dict(kind="unique",
                            unique_id=i, size=1, repr=t))]
                if mode == "overwritten":
                    ops.append(dict(opcode="COPY", inputs=[x], output=cond, op_id="q"))
                ops.append(dict(opcode="CBRANCH", inputs=[dest, cond]))
                actual = PcodeDeobfuscator.detect_opaque_predicates(ops)["is_obfuscated"]
                check("logic."+mode, actual == (mode == "same"), (op,t), mode=="same",actual)


def graphs():
    rng = random.Random(seed)
    for n in [1,2,3,4,5,8,16,32,64,128]:
        for _ in range(250):
            adj = [[] for _ in range(n)]
            density = rng.choice([0.25, 1, 2, 4])/n
            for u in range(n):
                adj[u] = [v for v in range(n) if rng.random() < density]
            # Kahn's elimination, independent of the engine's DFS.
            deg = Counter(v for a in adj for v in a)
            queue = deque(i for i in range(n) if deg[i] == 0)
            seen = 0
            while queue:
                seen += 1
                for v in adj[queue.popleft()]:
                    deg[v] -= 1
                    if not deg[v]:
                        queue.append(v)
            g = CFG.analyze_cfg([dict(id=i, successors=a) for i,a in enumerate(adj)])
            check("graph.cycle", bool(g["back_edges_count"]) == (seen<n),adj,seen<n,g["back_edges_count"])
            check("graph.edges",g["edge_count"]==sum(map(len,adj)),adj)
    for n in (100,500,1000,2000,5000,10000):
        try:
            g = CFG.analyze_cfg([dict(id=i, successors=[i+1] if i+1<n else []) for i in range(n)])
            actual = g["back_edges_count"]
        except RecursionError:
            actual = "RecursionError"
        check("graph.depth."+str(n), actual==0, n, 0, actual)
    for count in (2,3,4,8):
        g = CFG.analyze_cfg([dict(id=i,successors=[]) for i in range(count)])
        check("graph.multicomponent", g["cyclomatic_complexity"]==count, count,
              count, g["cyclomatic_complexity"])
    diamond = [[1,2],[3],[3],[]]
    g = CFG.analyze_cfg([dict(id=i,successors=a) for i,a in enumerate(diamond)])
    check("graph.dag_label",g["topology"]!="ACYCLIC_TREE",diamond,"DAG, not tree",g["topology"])


def distributions():
    rng = random.Random(seed)
    for i in range(2048):
        data = rng.randbytes(i*2)
        h = sum(-c/len(data)*math.log2(c/len(data)) for c in Counter(data).values())
        actual = BinaryFormatInspector.compute_shannon_entropy(data)
        check("entropy",abs(actual-h)<1e-10,i,h,actual)
    # Test all upper 16 bits with six low-word rounding boundaries.
    for lo in [0,1,32767,32768,32769,65535]:
        words = (np.arange(65536,dtype=np.uint32)<<16) | lo
        raw = SafetensorsHandler._float32_to_bf16_bytes(words.view(np.float32))
        for high,(out,) in enumerate(struct.iter_unpack("<H",raw)):
            if high & 0x7f80 == 0x7f80 and (high & 127 or lo):
                check("bf16.nan",out & 0x7f80==0x7f80 and out & 127,hex(high<<16|lo),"NaN",hex(out))
            else:
                ref = high + int(lo > 32768 or (lo==32768 and high%2==1))
                check("bf16.numeric",out==ref,hex(high<<16|lo),hex(ref),hex(out))


def matching():
    rng = np.random.default_rng(seed)
    a = rng.normal(size=(256,64)).astype(np.float32)
    b = rng.normal(size=(256,64)).astype(np.float32)
    for mode in ["raw","unit"]:
        if mode == "unit":
            for x in (a,b):
                x /= np.linalg.norm(x,axis=1,keepdims=True)
        values = Matcher.match_batch(a,b)
        reference = 1-cdist(a,b,metric="cosine")
        errors = np.abs(values-reference)>1e-5
        check("cosine."+mode,not errors.any(),"[0,0]",reference[0,0],values[0,0],
              values.size,int(errors.sum()))
    index = PcodeSimilarityIndex()
    names = ["INT_ADD","INT_SUB","INT_OR","INT_AND","INT_XOR","INT_LEFT","RETURN","COPY","LOAD"]
    for i in range(256):
        ops = [dict(opcode=str(name)) for name in rng.choice(names,20)]
        index.index_function(dict(name=str(i),pcode_ops=ops))
    for i in range(100):
        ops = [dict(opcode=str(name)) for name in rng.choice(names,20)]
        ref = PcodeVectorizer.vectorize_high_function(ops)["vector"]
        scores = 1-cdist(index.matrix,[ref],metric="cosine").ravel()
        expected = sorted(scores,reverse=True)[:8]
        got = [m["pcode_cosine_similarity"] for m in index.search(ops,threshold=-1,limit=8)["matches"]]
        check("search.top8",len(got)==8 and np.allclose(got,expected,atol=0.000051),i,expected,got)
    def gate(op):
        return [dict(opcode="COPY",inputs=["a"],output="u"),
                dict(opcode="COPY",inputs=["b"],output="v"),
                dict(opcode=op,inputs=["u","v"],output="w"),
                dict(opcode="INT_ADD",inputs=["w","1"],output="t"),
                dict(opcode="INT_LEFT",inputs=["t","1"],output="z"),
                dict(opcode="RETURN",inputs=["dest","z"])]

    import operator
    import itertools
    functions = {"INT_AND":operator.and_, "INT_OR":operator.or_, "INT_XOR":operator.xor}
    for left,right in itertools.combinations(functions,2):
        # Inputs are bytes widened to 32 bits before the first operation.
        def evaluate(name,x,y):
            return (functions[name](x,y)+1)<<1
        different = sum(evaluate(left,x,y)!=evaluate(right,x,y)
                        for x,y in itertools.product(range(256),repeat=2))
        pair = Matcher.match(gate(left),gate(right))
        key = "semantic."+left+"."+right
        check(key,not different or not pair["is_semantic_match"],left+"/"+right,
              "different behavior",pair["confidence"])
        results[key].update(reference_inputs=65536,different_outputs=different,
                            similarity=pair["pcode_cosine_similarity"],confidence=pair["confidence"])


def matrices():
    rng = np.random.default_rng(seed)
    for i in range(2048):
        n,m,k = map(int,rng.integers(1,25,3))
        a = rng.integers(-32,33,(n,m)).astype(np.float32)
        if i%3 == 0:
            a[:,1:] = 0
        if not a.any():
            a[0,0]=1
        ref = svd(a.astype(float),compute_uv=False,lapack_driver="gesvd")
        actual = S.analyze_svd(a,k)
        d = actual["singular_values"]
        check("matrix.spectrum",np.allclose(d,ref[:k],atol=1e-5,rtol=1e-5),i,ref[:k],d)
        ratio = sum(ref[:k]**2)/sum(ref**2)
        check("matrix.energy", abs(actual["energy_retained_ratio"]-ratio)<1e-5,
              i,ratio,actual["energy_retained_ratio"])
        er = C.compute_effective_rank(a)
        prob = ref[ref>0]/sum(ref)
        rk = math.exp(-sum(p*math.log(p) for p in prob))
        check("matrix.rank",abs(er["effective_rank"]-rk)<0.0002,i,rk,er["effective_rank"])
        pr = sum(ref**2)**2/sum(ref**4)
        check("matrix.participation", abs(er["participation_ratio"]-pr)<0.0002,
              i,pr,er["participation_ratio"])
        b = a.T if i%2 else a
        ext = S.analyze_sparse_extremes(b,k)["extremes"]
        ordered = sorted(map(abs,b.ravel().tolist()),reverse=True)[:k]
        check("matrix.topk",ordered==[r["abs_value"] for r in ext] and
              all(b[tuple(r["coordinates"])]==r["value"] for r in ext) and
              len({tuple(r["coordinates"]) for r in ext})==len(ext),i,ordered,ext)
        r,c = int(rng.integers(0,n+2)),int(rng.integers(0,m+2))
        sl = S.analyze_coordinate_slice(a,r,r+k,c,c+k)
        check("matrix.slice",sl["slice_values"]==a[r:r+k,c:c+k].tolist(),i)
    for scale in [1e-20,1e-14,1e-10,1e-8,1e-5,1e-4,1e-3,1,1e4,1e10,1e15,1e20,1e30]:
        for n in [1,2,4,8,16,32]:
            a = np.eye(n,dtype=np.float32)*scale
            s = S.analyze_svd(a,64)
            d = C.compute_effective_rank(a)
            case = f"{n}I * {scale}"
            for name,actual,ref in [("energy",s["energy_retained_ratio"],1),
                                   ("condition",s["spectral_condition_number"],1),
                                   ("rank",d["effective_rank"],n),
                                   ("participation",d["participation_ratio"],n)]:
                check("scale."+name,math.isclose(actual,ref,rel_tol=1e-5,abs_tol=0.0002),case,ref,actual)
            try:
                json.dumps([s,d],allow_nan=False)
                ok=True
            except ValueError:
                ok=False
            check("scale.strict_json",ok,case,"finite","non-finite")
    for a in [np.array(1.), np.empty((0,0)), np.empty((2,0)), np.empty((0,1,2)),
              np.array([[np.nan]]),np.array([[np.inf]]),np.array([[-np.inf]])]:
        for mode in ["svd_modes","sparse_extremes","coordinate_slice"]:
            try:
                data = S.inspect_subspace(a,mode)
                json.dumps(data,allow_nan=False)
                outcome = "object" if isinstance(data,dict) else type(data).__name__
            except Exception as exc:
                outcome = type(exc).__name__
            check("boundary."+mode,outcome=="object",repr(a),"JSON object or error object",outcome)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output",type=Path)
    parser.add_argument("--managed",action="store_true")
    args = parser.parse_args()
    start = time.perf_counter()
    with np.errstate(all="ignore"):
        for fn in (integers, gates, graphs, distributions, matrices, matching):
            fn()
    summary = dict(seed=seed,python=sys.version.split()[0],numpy=np.__version__,scipy=scipy.__version__,
                   groups=results,seconds=round(time.perf_counter()-start,3))
    if args.managed:
        from managed import run
        summary["managed"]=run()
    args.output.write_text(json.dumps(summary,indent=2,allow_nan=False),encoding="utf-8")
    for key, row in results.items():
        print(key,row["failed"],"/",row["checks"])
    if any(row["failed"] for row in results.values()):
        raise SystemExit("Foundations regression")
    if args.managed:
        cases = summary["managed"]["cases"]
        if len(cases) < 30 or any(row["status"] != "correct" for row in cases.values()):
            raise SystemExit("Managed differential regression")
