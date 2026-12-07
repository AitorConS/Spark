#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A/B performance test of two Spark binaries, as Firecracker's CI does it:
the same workload on A (the base) and B (the change), interleaved so that
both see the same noise, then a permutation test on each metric.

    tests/perf/ab.py --a base/spark --b head/spark --kernel jkernel \
        --program hello-std [--runs 40] [--threshold 0.10] [--strict]

Metrics, one sample per VM:

  boot_ms   from the start of `spark run` to its exit: the VMM's set-up,
            the guest's boot, a program that prints and exits, the
            teardown. What a user waits for.
  rss_kib   the peak resident memory of the VMM process tree.

A metric regresses when B is worse than A by more than --threshold (a
fraction of A's median) and by more than its noise floor, and the
difference is significant (p < --alpha). With --strict the script then
exits 1; without, it only reports. The report is Markdown, on stdout and
appended to $GITHUB_STEP_SUMMARY when set.
"""

import argparse
import json
import os
import random
import statistics
import subprocess
import sys
import time

# Below these the difference is noise on any machine we run on, however
# significant: a millisecond of scheduling, a page or two of allocator.
NOISE_FLOOR = {"boot_ms": 2.0, "rss_kib": 256.0}


def one_run(spark, kernel, program, cpus, memory, timeout):
    args = [spark, "run", "--kernel", kernel, "--cpus", str(cpus),
            "--memory", str(memory), "--initrd", program]
    start = time.monotonic()
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    deadline = start + timeout
    while True:
        pid, status, usage = os.wait4(proc.pid, os.WNOHANG)
        if pid:
            break
        if time.monotonic() > deadline:
            proc.kill()
            proc.wait()
            raise SystemExit(f"{spark}: no exit within {timeout} s")
        time.sleep(0.0005)
    elapsed = (time.monotonic() - start) * 1000
    out = proc.stdout.read().decode(errors="replace")
    code = os.waitstatus_to_exitcode(status)
    last = out.strip().splitlines()[-1].strip() if out.strip() else ""
    if code != 0 or last != "jk: exit 0":
        raise SystemExit(f"{spark}: the program did not exit cleanly (status {code}): {last!r}\n{out[-2000:]}")
    # ru_maxrss of wait4 is the process waited for; its children (the
    # network helper) are not started for this workload.
    return {"boot_ms": elapsed, "rss_kib": float(usage.ru_maxrss)}


def permutation_p(a, b, rounds, rng):
    """Two-sided p-value of the difference of means under exchangeability."""
    observed = abs(statistics.fmean(b) - statistics.fmean(a))
    pooled = a + b
    n = len(a)
    hits = 0
    for _ in range(rounds):
        rng.shuffle(pooled)
        if abs(statistics.fmean(pooled[n:]) - statistics.fmean(pooled[:n])) >= observed:
            hits += 1
    return (hits + 1) / (rounds + 1)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--a", required=True, help="the base binary")
    p.add_argument("--b", required=True, help="the binary under test")
    p.add_argument("--kernel", required=True)
    p.add_argument("--program", required=True)
    p.add_argument("--runs", type=int, default=40, help="VMs per binary")
    p.add_argument("--warmup", type=int, default=3, help="VMs per binary not counted")
    p.add_argument("--cpus", type=int, default=2)
    p.add_argument("--memory", type=int, default=256)
    p.add_argument("--timeout", type=float, default=60)
    p.add_argument("--threshold", type=float, default=0.10)
    p.add_argument("--alpha", type=float, default=0.01)
    p.add_argument("--strict", action="store_true", help="exit 1 on a regression")
    p.add_argument("--json", help="write the samples here")
    o = p.parse_args()

    rng = random.Random(0x5A4B)
    samples = {"a": [], "b": []}
    for i in range(o.warmup + o.runs):
        # Interleaved, in a random order per pair: neither binary always
        # runs right after the other.
        pair = ["a", "b"]
        rng.shuffle(pair)
        for side in pair:
            r = one_run(getattr(o, side), o.kernel, o.program, o.cpus, o.memory, o.timeout)
            if i >= o.warmup:
                samples[side].append(r)

    rows, regressed = [], []
    for metric, floor in NOISE_FLOOR.items():
        a = [s[metric] for s in samples["a"]]
        b = [s[metric] for s in samples["b"]]
        ma, mb = statistics.median(a), statistics.median(b)
        change = (mb - ma) / ma if ma else 0.0
        pval = permutation_p(a, b, 10000, rng)
        worse = mb - ma > floor and change > o.threshold and pval < o.alpha
        if worse:
            regressed.append(metric)
        verdict = "**regression**" if worse else ("better" if ma - mb > floor and -change > o.threshold and pval < o.alpha else "same")
        rows.append(f"| {metric} | {ma:.1f} | {mb:.1f} | {change:+.1%} | {pval:.4f} | {verdict} |")

    report = "\n".join([
        f"### Spark A/B: {os.path.basename(o.program)}, {o.runs} VMs each, {o.cpus} vCPU, {o.memory} MiB",
        "",
        "| metric | A median | B median | change | p | verdict |",
        "|---|---|---|---|---|---|",
        *rows,
        "",
        f"A regression is a change worse than {o.threshold:.0%} and the noise floor, with p < {o.alpha}.",
    ])
    print(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(report + "\n")
    if o.json:
        with open(o.json, "w") as f:
            json.dump(samples, f)
    if regressed and o.strict:
        print(f"regressed: {', '.join(regressed)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
