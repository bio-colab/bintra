# TinyRetroPad Windows regression

Run from the repository root with the supplied archive as an external fixture.

```powershell
python -B benchmarks/tinyretropad/run.py workspace/phase6/TinyRetroPad-main.zip
```

The runner checks both member digests, copies only the executable to a temporary
directory and maps it read-only with SEC_IMAGE_NO_EXECUTE. It never starts the
editor or runs the build script. The Windows comparison covers the file length
only. CLI and MCP receive the executable alone. A nonzero exit rejects a failed
check or a different revision.

The original inspection returned a null file offset for RVA 0x5c. This PE32
has zero sections, equal four-byte alignments and a short optional header.
Windows mapped all 2794 bytes at matching relative offsets on the test host.
BINTRA labels this mapping as inferred. It does not assert loader acceptance
on other hosts or that the entry point is the source-level MainEntry.

The reference source is a separate evidence channel. Its call sites and their
textual order are neither runtime observations nor points for binary behavior
prediction. The next comparison should record predictions first, then compare
opening and saving disposable copies of empty, ASCII, multiline and non-ASCII
text. Record original and saved bytes, Windows code page and observed control
text separately. Keep unobserved cases unscored. Rebuilding with MASM and
Crinkler and verifying source-to-binary correspondence remain separate work.

## Binary-only text editor hypothesis

Use a fresh output path. The first process copies each supplied PE to a temporary
file named sample.exe and invokes CLI and MCP on that copy. It checks both hashes
and identical predictions and prints the SHA-256 of the new JSON file. Only the
second process reads the reference archive. It verifies the supplied snapshot
digest and selects the target by hash after predictions are fixed.

```powershell
$hash = python -B benchmarks/tinyretropad/predict.py predictions.json workspace/phase6/trpad.exe
python -B benchmarks/tinyretropad/compare.py predictions.json workspace/phase6/TinyRetroPad-main.zip $hash
```

Optional additional GUI EXEs follow the first sample, in input order. The output
records hashes, not names. Never infer a negative result from an unknown state.
This experiment tests one hypothesis. It does not assign arbitrary program roles.
The rule uses direct or delayed file imports, a text format marker and either
a Rich Edit class literal or both Find and Replace dialogs. The literal search
covers at most the first 4 MiB. A candidate can still be another type of program.

The five comparison targets are source indicators for two dialogs, two file
operations and the Rich Edit class. A matching indicator does not demonstrate
execution. Library loading is outside this hypothesis. The original source was
known during development. The comparison measures evidence recovery on a known
case, not generalization to unseen software. Preserve the emitted digest outside
the snapshot if it is to be independently checked later.
