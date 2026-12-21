"""Fresh adversarial inputs and compositions, outside the original 30 fixtures."""
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from pe_deep_forensics import SemanticBinaryDiffer
from security import ExecutionGuard


def verify():
    seed = 775034
    rng = random.Random(seed)
    values = [rng.randint(-2**31, 2**31-1) for _ in range(32)]
    csc = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    programs = {"identity": "Console.WriteLine(x);"}
    for i in range(4):
        n, k = rng.randint(3, 9), rng.randint(12, 123)
        programs[f"mixed{i}"] = f"Console.WriteLine(((x*{k})^(x>>{n}))+(x%{n})-x/{k});"
        programs[f"loop{i}"] = (f"int s=x;for(int i=0;i<{n};i++)s=(s*{k})^i;"
                                "Console.WriteLine(s);")
    programs["rectangular"] = (
        "int[,] m={{2,x,5},{-1,3,7}};int s=0;"
        "for(int i=0;i<2;i++)for(int j=0;j<3;j++)s+=m[i,j]*(i+j);Console.WriteLine(s);")
    programs["array"] = (
        "int[] a={x,-4,7,2,10,1};int s=0;"
        "for(int i=5;i>=0;i--)s+=a[i]*(i+3);Console.WriteLine(s);")
    programs["branch"] = "if(x<1000)Console.WriteLine(x^15);else Console.WriteLine(x&7);"
    cases = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name, body in programs.items():
            src = Path(tmp) / (name+".cs")
            target = src.with_suffix(".exe")
            src.write_text("using System; class Demo {static void Main(string[] args){"
                           "int x=int.Parse(args[0]);unchecked{" + body + "}}}", encoding="ascii")
            subprocess.run([str(csc), "/nologo", "/optimize+", "/out:"+str(target), str(src)],
                           check=True, timeout=20, cwd=tmp)
            with ExecutionGuard.scoped_session(target_binary_path=str(target)):
                prediction = SemanticBinaryDiffer().diff_pe_binaries(
                    str(target), str(Path(tmp)/"identity.exe"), integer_inputs=values)["behavior"]
            observed = [int(subprocess.check_output([str(target), str(x)], timeout=5, cwd=tmp))
                        for x in values]
            expected_diff = [x for x, y in zip(values, observed) if x != y]
            passed = (prediction.get("outputs") == [observed, values] and
                      prediction.get("different_inputs") == expected_diff and
                      prediction.get("executed") is False)
            cases[name] = dict(passed=passed, body=body, observed=observed,
                               predicted=prediction.get("outputs", [None])[0], status=prediction["status"])
    return dict(seed=seed, inputs=values, cases=cases)


if __name__ == "__main__":
    result = verify()
    Path(sys.argv[1]).write_text(json.dumps(result, indent=2), encoding="utf-8")
    failed = [k for k,v in result["cases"].items() if not v["passed"]]
    if failed:
        raise SystemExit(str(failed))
