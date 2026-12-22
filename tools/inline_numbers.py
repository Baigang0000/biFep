"""Optional helper to inline numbers.tex macro calls into the paper sources.

The current paper imports numbers.tex directly. This helper is retained for
making a standalone source copy; it replaces macro calls, not numeric literals
that were already inlined. Paths are anchored so it runs from anywhere.
"""

import os
import re
from pathlib import Path

os.chdir(
    Path(__file__).resolve().parent.parent
    / "bidirectional_FEP_paper_ndss"
    / "paper_NDSS_2027"
)

defs = {}
with open("numbers.tex", encoding="utf-8") as f:
    for line in f:
        m = re.match(r"\\newcommand\{\\(\w+)\}\{(.*)\}\s*$", line)
        if m:
            defs[m.group(1)] = m.group(2)
print(f"parsed {len(defs)} macros")

names = sorted(defs, key=len, reverse=True)
total = 0
for path in ["main.tex", "construction.tex", "eval.tex", "appendix.tex"]:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    count = 0
    for name in names:
        value = defs[name]
        pat_braced = re.compile(re.escape("\\" + name) + r"\{\}")
        pat_bare = re.compile(re.escape("\\" + name) + r"(?![A-Za-z])")
        text, c1 = pat_braced.subn(lambda m: value, text)
        text, c2 = pat_bare.subn(lambda m: value, text)
        count += c1 + c2
    text, c3 = re.subn(r"\\input\{numbers\}\n", "", text)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"{path}: {count} macro uses inlined, {c3} input line removed")
    total += count

print(f"total inlined: {total}")
