"""Compare frozen binary evidence to source witnesses without rescoring the binary."""
import argparse
import hashlib
import json
import zipfile
from pathlib import Path

from run import ASM, EXE, member, source_reference

REFERENCE = {"open_dialog": "GetOpenFileNameA", "save_dialog": "GetSaveFileNameA",
             "read_file": "ReadFile", "write_file": "WriteFile", "rich_edit": "rich_edit_class"}


def compare(snapshot, archive_path, expected_hash):
    payload = snapshot.read_bytes()
    if hashlib.sha256(payload).hexdigest() != expected_hash:
        raise ValueError("snapshot_changed")
    rows = json.loads(payload)
    target, = [row for row in rows if row["sha256"] == EXE]
    predicted = target["prediction"]
    with zipfile.ZipFile(archive_path) as archive:
        source = member(archive, "trpad.asm", ASM)
    witnesses, lines = source_reference(source)
    if not all(witnesses.values()):
        raise ValueError("missing_source_reference")
    supported = sorted(set(REFERENCE).intersection(predicted["signals"]))
    return {"snapshot_sha256": expected_hash, "source_sha256": ASM, "binary_sha256": EXE,
            "hypothesis": predicted["hypothesis"], "state": predicted["state"],
            "source_reference": REFERENCE, "source_order": lines,
            "matched_signals": supported, "unresolved_signals": sorted(set(REFERENCE) - set(supported)),
            "matched_count": len(supported), "reference_count": len(REFERENCE),
            "runtime_behavior": "unverified", "build_correspondence": "unverified"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("expected_hash")
    args = parser.parse_args()
    print(json.dumps(compare(args.snapshot, args.archive, args.expected_hash), indent=2))
