#!/usr/bin/env python3
"""The speed gate's comparison (#35): CPU time per packet of two builds, in rounds.

Each round runs the base build, then the head build, then the base build again,
so that head/base and base/base are measured alike and side by side. The median
of each ratio over the rounds is reported, with the spread of base/base: what
the same build differs from itself on this machine.

Each run also counts the allocations of every thread per packet, and the bytes
they ask for. Those don't depend on the machine, so they catch what a time limit
can't on a shared machine: a change that copies each packet into a buffer of its
own cost no CPU time that the noise didn't hide (1.002 of base), but 1.25 more
allocations and 926 more bytes per packet.

With --limit, a median head/base of CPU time above it fails the run; with
--allocations and --bytes, a median of head's counts per packet more than that
above base's does. Without a limit, a figure is only reported. CPU time counts
what the work costs, not how long packets waited: this catches costs, not
longer pings.

The limits that CI sets (speed-gate.yml), from the runs before them (2026-12-30):
- CPU time, 1.05: three runs on GitHub's runners, 15 rounds, gave medians of
  head/base from 0.999 to 1.007 and of base/base from 1.001 to 1.010; single
  rounds from 0.984 to 1.047. The level itself differs by 13 % from runner to
  runner, so only the ratio within a run counts.
- Allocations, +0.5 per packet, and bytes, +640 per packet: the same build
  against itself on a Mac, 3 rounds, counted 2.75 to 3.00 allocations and 2,422
  to 2,606 bytes per packet, and medians 0.03 and 23 bytes apart. A throwaway
  branch that copied each packet once more in the dataplane's outbound task
  counted +1.25 allocations and +926 bytes, and failed.
A copy into a buffer that already exists allocates nothing, and costs too
little CPU time for the limit. Inside the dataplane and the tunnel, their
per-batch budgets catch it: they check that a packet's bytes didn't move.
Elsewhere on the way, nothing does yet.

Usage:
    gate.py --base BIN --head BIN [--rounds N] [--limit RATIO]
            [--allocations MORE] [--bytes MORE] [--summary FILE]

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
COUNTS = re.compile(
    r"allocations_per_packet=([0-9.]+) allocated_bytes_per_packet=([0-9.]+)")


class Run:
    """One measurement: CPU time, allocations and bytes allocated per packet.

    A base from before the counts were added has none: they are None."""

    def __init__(self, ns: float, allocations: float | None,
                 allocated: float | None):
        self.ns, self.allocations, self.allocated = ns, allocations, allocated


def measure(binary: str) -> Run:
    """Runs the measurement once and returns what it costs per packet."""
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
    counts = COUNTS.search(run.stdout)
    if counts is None:
        return Run(float(found.group(1)), None, None)
    return Run(float(found.group(1)), float(counts.group(1)),
               float(counts.group(2)))


def count_lines(name: str, unit: str, base: list, head: list,
                more: float | None) -> tuple[list, bool]:
    """The report on one count per packet, and whether it passes."""
    if any(v is None for v in base + head):
        return [f"{name}: not counted by both builds, so not checked.", ""], True
    b, h = statistics.median(base), statistics.median(head)
    lines = [
        f"{name} per packet, median: base {b:.3f}, head {h:.3f}"
        f" ({h - b:+.3f}); base from {min(base):.3f} to {max(base):.3f},"
        f" head from {min(head):.3f} to {max(head):.3f}.",
    ]
    passes = more is None or h - b <= more
    if more is None:
        lines.append("Reports only: no limit is set.")
    elif passes:
        lines.append(f"Within the limit of {more:+g} {unit}.")
    else:
        lines.append(f"**Above the limit of {more:+g} {unit}.**")
    return lines + [""], passes


def report(rows: list, limit: float | None, allocations: float | None,
           allocated: float | None) -> tuple[str, bool]:
    """The report in Markdown, and whether the run passes."""
    ratios = [head.ns / base.ns for base, head, _ in rows]
    same = [again.ns / base.ns for base, _, again in rows]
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
            f"| {i} | {base.ns:.1f} | {head.ns:.1f} | {again.ns:.1f} "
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
        lines.append("CPU time reports only: no limit is set.")
    elif passes:
        lines.append(f"CPU time is within the limit of {limit:.3f}.")
    else:
        lines.append(f"**CPU time is above the limit of {limit:.3f}.**")
    lines.append("")
    bases = [run for base, _, again in rows for run in (base, again)]
    heads = [head for _, head, _ in rows]
    for name, unit, field, more in [
            ("Allocations", "allocations", "allocations", allocations),
            ("Bytes allocated", "bytes", "allocated", allocated)]:
        more_lines, ok = count_lines(
            name, unit, [getattr(r, field) for r in bases],
            [getattr(r, field) for r in heads], more)
        lines += more_lines
        passes = passes and ok
    return "\n".join(lines) + "\n", passes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="the base build's test binary")
    parser.add_argument("--head", required=True, help="the head build's test binary")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--limit", type=float, default=None,
                        help="the highest median head/base of CPU time that passes")
    parser.add_argument("--allocations", type=float, default=None,
                        help="the most allocations per packet that head may"
                        " make above base, in medians")
    parser.add_argument("--bytes", type=float, default=None,
                        help="the most bytes allocated per packet that head may"
                        " ask for above base, in medians")
    parser.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY"),
                        help="a file to append the report to")
    args = parser.parse_args()

    rows = []
    for i in range(args.rounds):
        rows.append((measure(args.base), measure(args.head), measure(args.base)))
        base, head, again = rows[-1]
        print(f"round {i + 1}: base {base.ns:.1f}, head {head.ns:.1f},"
              f" base again {again.ns:.1f} ns per packet; allocations"
              f" {base.allocations}, {head.allocations}, {again.allocations};"
              f" bytes {base.allocated}, {head.allocated}, {again.allocated}",
              flush=True)
    text, passes = report(rows, args.limit, args.allocations, args.bytes)
    print(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as summary:
            summary.write(text)
    return 0 if passes else 1


if __name__ == "__main__":
    sys.exit(main())
