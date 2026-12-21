"""Compare the public binary differ with a local .NET Framework reference."""
import os
from pathlib import Path
import subprocess
import tempfile

from pe_deep_forensics import SemanticBinaryDiffer
from security import ExecutionGuard


def run():
    csc = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    tests = {
        'identity': 'x', 'add': 'x+1', 'sub': '3-x', 'neg': '-x', 'multiply': 'x*7',
        'quadratic': 'x*x-2*x+1', 'division': 'x/3', 'remainder': 'x%3',
        'AND': '(x&1)&((x>>1)&1)', 'OR': '(x&1)|((x>>1)&1)',
        'XOR': '(x&1)^((x>>1)&1)', 'NOT': '(~x)&1',
        'NAND': '1-((x&1)&((x>>1)&1))', 'NOR': '1-((x&1)|((x>>1)&1))',
        'XNOR': '1-((x&1)^((x>>1)&1))',
        'shift_left': 'x<<1', 'shift_right': 'x>>1', 'branch': 'x<0?0:1',
        'and_mask': 'x&1', 'or_mask': 'x|2', 'xor_mask': 'x^3', 'complement': '~x'
    }
    statements = {
        "loop": "int s=0;for(int i=0;i<4;i++)s+=x;Console.WriteLine(s);",
        "bubble": ("int[] v={5,x,-1,7};for(int k=3;k>0;k--)for(int i=0;i<k;i++)"
                   "if(v[i]>v[i+1]){int t=v[i];v[i]=v[i+1];v[i+1]=t;}Console.WriteLine(v[1]);"),
        "binary_search": ("int[] v={-1,1,2,4,7};int l=0,h=4;while(l<=h){int m=(l+h)/2;"
                          "if(v[m]==x){Console.WriteLine(m);return;}if(v[m]<x)l=m+1;else h=m-1;}"
                          "Console.WriteLine(-1);"),
        "dot_product": ("int[] u={x,2,3},v={2,-3,4};int s=0;"
                        "for(int i=0;i<3;i++)s+=u[i]*v[i];Console.WriteLine(s);"),
        "matmul": ("int[,] u={{x,2},{3,4}},v={{2,1},{5,7}},w=new int[2,2];"
                   "for(int i=0;i<2;i++)for(int j=0;j<2;j++)for(int k=0;k<2;k++)"
                   "w[i,j]+=u[i,k]*v[k,j];Console.WriteLine(w[0,0]);"),
        "transpose": ("int[,] u={{1,2},{x,4}},v=new int[2,2];"
                      "for(int i=0;i<2;i++)for(int j=0;j<2;j++)v[i,j]=u[j,i];Console.WriteLine(v[0,1]);"),
        "determinant": "int[,] u={{x,2},{3,4}};Console.WriteLine(u[0,0]*u[1,1]-u[0,1]*u[1,0]);",
        "full_adder": ("int p=x&1,q=(x>>1)&1,c=(x>>2)&1;"
                       "Console.WriteLine((p^q^c)+2*((p&q)|(c&(p^q))));")
    }
    tests.update(dict.fromkeys(statements))
    values = list(range(8)) + [-2147483648, -2147483647, -17, -1, 2147483646, 2147483647]
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name, expr in tests.items():
            src = folder / (name + '.cs')
            exe = src.with_suffix('.exe')
            body = ('Console.WriteLine(unchecked(' + expr.replace('x', 'int.Parse(a[0])') + '));'
                    if expr else 'int x=int.Parse(a[0]);' + statements[name])
            src.write_text('using System; class Demo {static void Main(string[] a){' + body + '}}')
            subprocess.run([str(csc), '/nologo', '/optimize+', '/out:' + str(exe), str(src)],
                           check=True, cwd=tmp, timeout=20, capture_output=True)
            actual = [int(subprocess.check_output([str(exe), str(v)], timeout=5, cwd=tmp)) for v in values]
            with ExecutionGuard.scoped_session(target_binary_path=str(exe)):
                diff = SemanticBinaryDiffer().diff_pe_binaries(
                    str(exe), str(folder/'identity.exe'), integer_inputs=values)
            pred = diff['behavior']
            expected = [v for v, a in zip(values, actual) if a != v]
            if pred['status'] == 'predicted':
                status = ('correct' if pred['outputs'] == [actual, values] and
                          pred['different_inputs'] == expected else 'incorrect')
            else:
                status = pred['status'] if 'outputs' not in pred else 'incorrect'
            results[name] = dict(status=status, observed=actual, predicted=pred.get('outputs', [None])[0])
    return dict(inputs=values, cases=results)


if __name__ == '__main__':
    import json
    import sys
    Path(sys.argv[1]).write_text(json.dumps(run(), indent=2))
