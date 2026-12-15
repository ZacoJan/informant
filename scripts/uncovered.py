#!/usr/bin/env python3
"""Prints each source line an lcov report marks as never executed."""
import sys

current, missed = None, {}
with open(sys.argv[1]) as f:
    for line in f:
        line = line.strip()
        if line.startswith("SF:"):
            current = line[3:]
        elif line.startswith("DA:") and current:
            num, hits = line[3:].split(",")[:2]
            if int(hits) == 0:
                missed.setdefault(current, []).append(int(num))
for path, nums in sorted(missed.items()):
    with open(path) as src:
        text = src.read().split("\n")
    short = path.split("/Sources/")[-1]
    for n in sorted(nums):
        print(f"{short}:{n}: {text[n - 1].strip()}")
