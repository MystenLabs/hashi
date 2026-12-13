#!/usr/bin/env python3
# Copyright (c) Mysten Labs, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Check which axioms the Lean theorems of an Aeneas project use.

Why it exists:
Lean accepts a proof that uses an `axiom` or a `sorry`. Thus a build that passes does
not show that each proof is complete. This script fails if a theorem uses an axiom
that is not permitted. It names no project, so a different project can use the same file.

How it works:
1. The permitted axioms are the three standard Lean axioms in `LEAN_AXIOMS`, and each
   `axiom` in the generated folder. That folder holds the Lean files from Aeneas.
   An `axiom` there is a Rust type or function with no body in Lean.
2. `#print axioms <theorem>` gives an axiom report in the build log.
   The report lists each axiom that the theorem uses. A `sorry` is in it as `sorryAx`.
3. The script fails if a given theorem does not have exactly one report.
   It fails if a report has an axiom that is not permitted.

Assumptions:
- A different check shows that the generated folder is the output of the translation.
- A person reviews the file that states each theorem. The script reads only its name.
- Each `#print axioms` line has `set_option pp.fullNames true in`.
  Without that option, Lean can print a short name, and the comparison of names fails.
- The proof files are not hostile. The script stops a mistake, not an attack.

Usage:
  lake build 2>&1 | tee build.log
  python3 check_axioms.py build.log <generated folder> <theorem>...
"""
import re
import sys
from pathlib import Path

LEAN_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
# The two forms of an axiom report. The first group is the list of axioms.
REPORT = r"'{name}' (?:depends on axioms: \[([^\]]*)\]|does not depend on any axioms)"


def main(log_path: str, generated: str, theorems: list[str]) -> int:
    permitted = set(LEAN_AXIOMS)
    for file in Path(generated).glob("*.lean"):
        permitted |= set(re.findall(r"^axiom\s+(\S+)", file.read_text(), re.MULTILINE))

    log = Path(log_path).read_text()
    errors = []
    for theorem in theorems:
        reports = re.findall(REPORT.format(name=re.escape(theorem)), log)
        if len(reports) != 1:
            errors.append(f"{theorem} has {len(reports)} axiom reports. It must have one.")
            continue
        for axiom in filter(None, (name.strip() for name in reports[0].split(","))):
            if axiom not in permitted:
                errors.append(f"{theorem} uses the axiom {axiom}. It is not permitted.")
    for error in errors:
        print(f"error: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3:]))
