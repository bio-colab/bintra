# BINTRA foundations benchmark

Run from the project root with Python, NumPy and SciPy installed.

```powershell
$env:PYTHONPATH = "src"
$env:OPENBLAS_NUM_THREADS = "1"
python benchmarks/foundations/run.py foundations-local.json --managed
python benchmarks/foundations/holdout.py foundations-holdout.json
```

The optional managed stage requires the Windows .NET Framework 4 compiler.
It compiles and runs only the fixed arithmetic examples in managed.py in a
temporary folder. It compares their outputs to the static PE differ against
an identity program. Omit --managed for the in-process checks alone.
The seconds field covers only the in-process stage. Exit code zero means
all requested checks passed. Inspect groups.*.failed and managed.cases.*.status.
The original baseline is results.json. The post-repair run is verified.json.
Opcode 0x66 moved from the unsupported set to a positive bitwise complement
check. All other baseline probes retain their original expectations.
The holdout script predicts outputs before running twelve additional
fixed-source programs on 32 seeded signed integers. Its reference record
is holdout.json. The Windows Python 3.12 CI job runs both scripts and
uploads its own JSON files. The test harness executes only the programs
it compiles. The BINTRA predictor does not load or run assemblies.

## How to read the results

- Checks have different units. Do not report an aggregate accuracy percentage.
  The seed fixes generation order. Counts include repeated variants and
  multiple checks on a single matrix or graph.
- Int32 uses 8192 affine instruction sequences with 64 inputs each. An
  independent integer polynomial is reduced to signed 32 bits once.
  The boundary probe checks rejection of selected opcode sequences.
- P-code is synthetic. An exact SSA identity and the branch condition operand
  are required for the XOR test. Each pattern has 128 names and two opcodes.
  A semantic match is scored against behavioral identity for these fixtures.
  Vector similarity alone measures shared features. The three six-operation
  fixtures compute (gate(a,b)+1)<<1 with byte inputs widened to 32 bits.
  Reference truth tables are separate from the three BINTRA match requests.
- Graph cycle detection uses Kahn elimination. Depth tests use chains.
  The disconnected diagnostic uses E - N + 2P with P weak components.
  The topology label probe distinguishes a diamond DAG from a tree.
- BF16 covers all upper words at six low-word boundaries. NaN payloads
  may change, but must remain NaNs. Entropy uses scalar frequency counts.
- Matrix checks use float64 SciPy GESVD, sorted magnitudes and direct
  indexing. Spectrum tolerances are 1e-5 absolute and relative. Rank and
  participation tolerate 0.0002 absolute error. Scaled identities test
  invariance under nonzero uniform rescaling. Boundary cases require a
  strict JSON object, including when the operation reports an error.
- Cosine uses SciPy cdist. Unit inputs test the internal search convention.
  Raw inputs probe the public batch method's normalization assumption.
  Search compares top-eight scores to brute force, allowing ties.
- These diagnostics target behavior and numeric consistency. They do not
  measure the prevalence of failures in real-world programs.
