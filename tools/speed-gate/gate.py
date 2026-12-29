#!/usr/bin/env python3
"""The speed gate's comparison (#35): CPU time per packet of two builds, in rounds.

Each round runs the base build, then the head build, then the base build again,
so that head/base and base/base are measured alike and side by side. The median
of each ratio over the rounds is reported, with the spread of base/base: what
the same build differs from itself on this machine.

It only reports while no limit is given. With --limit, a median head/base above
it fails the run. CPU time counts what the work costs, not how long packets
waited: this catches costs, not longer pings.

Usage:
    gate.py --base BIN --head BIN [--rounds N] [--limit RATIO] [--summary FILE]

BIN is a ts_runtime test binary that has the `cpu_per_packet` test.
"""

import argparse
import os
import re
import statistics
import subprocess
import sys

TEST = "cpu_gate_test::cpu_per_packet"
RESULT = re.compile(r"cpu_ns_per_packet=([0-9.]+)")


def measure(binary: str) -> float:
    """Runs the measurement once and returns its CPU time per packet, in ns."""
    run = subprocess.run(
        [binary, "--ignored", "--exact", "--nocapture", "-q", TEST],
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    found = RESULT.search(run.stdout)
    if run.returncode != 0 or found is None:
        sys.stderr.write(run.stdout[-4000:] + run.stderr[-4000:])
        raise SystemExit(f"{binary}: the measurement failed ({run.returncode})")
    return float(found.group(1))


def report(rows: list, limit: float | None) -> tuple[str, bool]:
    """The report in Markdown, and whether the run passes."""
    ratios = [head / base for base, head, _ in rows]
    same = [again / base for base, _, again in rows]
    ratio, noise = statistics.median(ratios), statistics.median(same)
    spread = max(same) - min(same)
    lines = [
        "## Speed gate: CPU time per packet",
        "",
        "CPU time counts what the work costs, not how long packets waited:"
        " this catches costs, not longer pings.",
        "",
        "| round | base (ns) | head (ns) | base again (ns) "
        "| head/base | base/base |",
        "|---|---|---|---|---|---|",
    ]
    for i, ((base, head, again), r, s) in enumerate(
            zip(rows, ratios, same), start=1):
        lines.append(
            f"| {i} | {base:.1f} | {head:.1f} | {again:.1f} "
            f"| {r:.3f} | {s:.3f} |")
    lines += [
        "",
        f"Median head/base: **{ratio:.3f}**, from {min(ratios):.3f} "
        f"to {max(ratios):.3f} (spread {max(ratios) - min(ratios):.3f}).",
        "",
        f"Median base/base: {noise:.3f}, from {min(same):.3f} "
        f"to {max(same):.3f} (spread {spread:.3f}): the same build against "
        "itself. The first run of a round tends to be faster, so both "
        "ratios lean the same way; compare them with each other.",
        "",
    ]
    passes = limit is None or ratio <= limit
    if limit is None:
        lines.append("Reports only, doesn't block yet: no limit is set.")
    elif passes:
        lines.append(f"Within the limit of {limit:.3f}.")
    else:
        lines.append(f"**Above the limit of {limit:.3f}.**")
    return "\n".join(lines) + "\n", passes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="the base build's test binary")
    parser.add_argument("--head", required=True, help="the head build's test binary")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--limit", type=float, default=None,
                        help="the highest median head/base that passes")
    parser.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY"),
                        help="a file to append the report to")
    args = parser.parse_args()

    rows = []
    for i in range(args.rounds):
        rows.append((measure(args.base), measure(args.head), measure(args.base)))
        print(f"round {i + 1}: base {rows[-1][0]:.1f}, head {rows[-1][1]:.1f},"
              f" base again {rows[-1][2]:.1f} ns per packet", flush=True)
    text, passes = report(rows, args.limit)
    print(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as summary:
            summary.write(text)
    return 0 if passes else 1


if __name__ == "__main__":
    sys.exit(main())
