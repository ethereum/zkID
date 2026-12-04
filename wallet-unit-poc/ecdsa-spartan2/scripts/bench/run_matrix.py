#!/usr/bin/env python3
"""Run matrix cells: round-robin over cells, reversed on alternate passes, idle-gated, one CONTROL row per visit.

A visit is one `openac_bench` process. A visit killed by a signal is retried up to 6 times with its rows dropped
and a CRASH row written per attempt. A visit that writes no ITER or DONE row is listed at the end and fails the run.
"""
import argparse
import glob
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

import stagelib as sl

FORBIDDEN_ANY = ("qemu-system", "emulator", "cargo", "rustc")
FORBIDDEN_ABOVE_5 = ("gradle", "flutter", "circom")
MAX_ATTEMPTS = 6
# A crash burst can outlast one retry, so a retry waits at least this long.
CRASH_WAIT = 10


def gate_failures(procs, total_limit=100.0, thermal=0):
    """`procs` is a list of (pcpu, command line). Returns the reasons the machine is not idle."""
    bad = []
    if thermal != 0:
        bad.append("thermal pressure unreadable" if thermal is None else f"thermal pressure {thermal}")
    for pcpu, cmd in procs:
        exe = os.path.basename(cmd.split()[0]) if cmd.split() else ""
        if any(f in exe for f in FORBIDDEN_ANY):
            bad.append(f"{exe} running")
        elif pcpu > 5.0 and any(f in exe for f in FORBIDDEN_ABOVE_5):
            bad.append(f"{exe} at {pcpu}%")
    total = sum(p for p, _ in procs)
    if total >= total_limit:
        bad.append(f"total cpu {total:.0f}%")
    return bad


def ps_snapshot():
    out = sl.sh(["ps", "-axo", "pcpu=,command="])
    procs = []
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            try:
                procs.append((float(parts[0]), parts[1]))
            except ValueError:
                pass
    return procs


def idle_gate(timeout, sleep=time.sleep, snapshot=ps_snapshot, gap=5, thermal=sl.thermal_pressure, total_limit=100.0):
    """True once two checks `gap` seconds apart both pass (nominal thermal pressure included); False on timeout."""
    deadline = time.time() + timeout
    while True:
        if not gate_failures(snapshot(), total_limit=total_limit, thermal=thermal()):
            sleep(gap)
            if not gate_failures(snapshot(), total_limit=total_limit, thermal=thermal()):
                return True
        if time.time() > deadline:
            return False
        sleep(gap)


def visit_order(cells, passes):
    """[(pass, cell)]: cells in order on even passes, reversed on odd ones; a cell stops after its own visit count."""
    order = []
    for p in range(passes):
        row = [c for c in cells if c["visits"] > p]
        order.extend((p, c) for c in (row if p % 2 == 0 else reversed(row)))
    return order


def bench_path(run_id, smoke):
    """Measurement output goes under runs/, smoke output under smoke/."""
    return os.path.join(sl.laptop_root(), "smoke" if smoke else "runs", run_id, "bench.jsonl")


def resolve_gap(run_id, cli_gap, overrides_path=None):
    """An explicit --gap wins, then <bench root>/gap-overrides.json ({run id: seconds}), then 30 s."""
    if cli_gap is not None:
        return cli_gap
    path = overrides_path or os.path.join(sl.bench_root(), "gap-overrides.json")
    if os.path.exists(path):
        return float(json.load(open(path)).get(run_id, 30))
    return 30.0


def smoke_estimates(smoke_dir=None):
    """cell id -> estimated seconds per iteration (warm prepare + present + verify totals) from the newest smoke rows."""
    smoke_dir = smoke_dir or os.path.join(sl.laptop_root(), "smoke")
    est, load = {}, {}
    for path in sorted(glob.glob(os.path.join(smoke_dir, "*", "bench.jsonl")), key=os.path.getmtime):
        cur, steps = None, {}
        for row in sl.read_jsonl(path):
            if row["kind"] == "CONTROL":
                cur = row["cell"]
                steps = {}
                est.pop(cur, None)
            elif row["kind"] == "ITER" and cur:
                if row["phase"] == "warm":
                    steps[row["step"]] = row["wall_us"] / 1e6
                elif row["step"] in ("key_load_prepare", "key_load_show"):
                    load[cur] = load.get(cur, 0) + row["wall_us"] / 1e6
            elif row["kind"] == "DONE" and cur:
                prepare = steps.get("prepare_total", steps.get("prepare_prove", 0))
                est[cur] = prepare + steps.get("present_total", 0) + steps.get("verify_total", 0) + steps.get("batch_reblind", 0)
    return est, load


def estimate_visit_s(cell, est, load, overhead=10):
    if cell["id"] not in est:
        return None
    return load.get(cell["id"], 0) + (1 + cell.get("warm", 5)) * est[cell["id"]] + overhead


def dry_run(cells, gap, gate=10, smoke_dir=None):
    """Lines of `pass cell est_s` in visit order, and the total estimated seconds (unknown cells count 0)."""
    est, load = smoke_estimates(smoke_dir)
    lines, total, unknown = [], 0.0, []
    passes = max(c["visits"] for c in cells)
    for p, cell in visit_order(cells, passes):
        v = estimate_visit_s(cell, est, load)
        if v is None:
            unknown.append(cell["id"])
        total += (v or 0) + gap + gate
        lines.append(f"pass {p} {cell['id']} {'?' if v is None else round(v)}s")
    return lines, total, sorted(set(unknown))


def build_cmd(cell, run_id, out, p, ctl, smoke=False, attempt=1, gate_failed=False):
    d = os.path.join(sl.stage_root(), cell["stage"])
    sub = ["generic", "run"] if cell.get("cmd") == "generic" else ["run"]
    extra = {"visit": p, "pass": p, "attempt": attempt, **({"gate": "failed"} if gate_failed else {}), **{k: ctl.get(k) for k in ("power", "therm", "thermal_pressure")}}
    cmd = [os.path.join(d, sl.BIN_NAME), *sub, "--dir", d, "--out", out, "--warm", str(cell.get("warm", 5)),
           "--run-id", run_id, "--extra", json.dumps(extra), *cell.get("args", []), *(["--smoke"] if smoke else [])]
    env = dict(os.environ)
    if cell.get("threads"):
        env["RAYON_NUM_THREADS"] = str(cell["threads"])
    env.update(cell.get("env", {}))
    return cmd, env, d


def has_result_rows(text):
    """True when the output holds an ITER or DONE row; a DEVICE row alone means the binary died before measuring."""
    for line in text.splitlines():
        if line.strip() and json.loads(line).get("kind") in ("ITER", "DONE"):
            return True
    return False


def run_visit(cell, run_id, p, ctl, bench_path, runner=None, smoke=False, gap=0, gate=None,
              sleep=None, snapshot=None, cpu_limit=None):
    """Returns True when the visit wrote an ITER or DONE row, whatever the exit code.

    A crash retry waits max(gap, CRASH_WAIT), re-runs the gate and writes its own CONTROL row with cpu_limit and gap.
    """
    sleep, snapshot = sleep or time.sleep, snapshot or sl.control_snapshot
    gate_failed = False
    for attempt in range(1, MAX_ATTEMPTS + 1):
        if attempt > 1:
            sleep(max(gap, CRASH_WAIT))
            passed = gate() if gate else None
            control = lambda ok, **more: sl.append_jsonl(bench_path, {**({"smoke": True} if smoke else {}), "kind": "CONTROL", "cell": cell["id"], "pass": p,
                                                                       "attempt": attempt, "idle_gate_pass": ok, "cpu_limit": cpu_limit, "gap": gap, **more, **snapshot()})
            if passed is False:
                control(False)
                sleep(gap)
                passed = gate()
            gate_failed = passed is False
            ctl = snapshot()
            control(passed, **({"gate": "failed"} if gate_failed else {}))
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tmp:
            out = tmp.name
        cmd, env, d = build_cmd(cell, run_id, out, p, ctl, smoke, attempt, gate_failed)
        r = (runner or subprocess.run)(cmd, cwd=d, env=env, capture_output=True, text=True)
        if r.returncode < 0:
            os.unlink(out)
            sl.append_jsonl(bench_path, {**({"smoke": True} if smoke else {}), "kind": "CRASH", "cell": cell["id"], "attempt": attempt, "signal": -r.returncode,
                                         "stderr_tail": r.stderr[-400:], "ts": int(time.time())})
            continue
        with open(out) as f:
            text = f.read()
        os.unlink(out)
        with open(bench_path, "a") as dst:
            dst.write(text)
        if r.returncode != 0:
            print(f"{cell['id']} pass {p}: exit {r.returncode}", file=sys.stderr)
        return has_result_rows(text)
    return False


def report_empty_visits(empty, out=None):
    """Prints every visit that kept no ITER or DONE row (crashed in all attempts, or died before measuring); returns the exit status."""
    if not empty:
        return 0
    out = out or sys.stderr
    print(f"!!! {len(empty)} visit(s) produced no ITER or DONE rows (crashed {MAX_ATTEMPTS} times or died before measuring):", file=out)
    for cell_id, p in empty:
        print(f"!!!   {cell_id} pass {p}", file=out)
    return 1


def require_smoke_for_overrides(args):
    """--warm, --visits and --no-gate change what a window measures, so they are for smoke runs only."""
    used = [f for f, v in (("--warm", args.warm is not None), ("--visits", args.visits is not None), ("--no-gate", args.no_gate)) if v]
    if used and not args.smoke:
        raise SystemExit(f"{' '.join(used)} only with --smoke")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("matrices", nargs="+", help="matrix JSON files")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--gap", type=float, default=None, help="seconds between visits (default: gap-overrides.json, else 30)")
    ap.add_argument("--gate-timeout", type=float, default=900)
    ap.add_argument("--cpu-limit", type=float, default=100.0, help="idle gate cap on total CPU percent across processes")
    ap.add_argument("--only", nargs="*", help="cell ids to run")
    ap.add_argument("--warm", type=int, help="override every cell's warm count (smoke runs)")
    ap.add_argument("--visits", type=int, help="override every cell's visit count (smoke runs)")
    ap.add_argument("--dry-run", action="store_true", help="print the visit order and estimated wall time, run nothing")
    ap.add_argument("--smoke", action="store_true", help="write to smoke/<run-id> and mark every row smoke: true")
    ap.add_argument("--no-gate", action="store_true", help="skip the idle gate (smoke runs only)")
    a = ap.parse_args(argv)
    require_smoke_for_overrides(a)
    a.gap = resolve_gap(a.run_id, a.gap)
    cells = []
    for m in a.matrices:
        cells.extend(json.load(open(m))["cells"])
    if a.only:
        cells = [c for c in cells if c["id"] in a.only]
    for c in cells:
        c["warm"] = a.warm if a.warm is not None else c.get("warm", 5)
        c["visits"] = a.visits if a.visits is not None else c["visits"]
    cells = [c for c in cells if c.get("cmd") in ("run", "generic")]
    if a.dry_run:
        lines, total, unknown = dry_run(cells, a.gap)
        print("\n".join(lines))
        print(f"estimated wall time: {total / 3600:.2f} h ({len(lines)} visits, gap {a.gap:.0f} s, idle gate about 10 s)")
        if unknown:
            print(f"no smoke estimate for: {' '.join(unknown)}")
        return
    bench = bench_path(a.run_id, a.smoke)
    empty = []
    caffeinate = subprocess.Popen(["caffeinate", "-dimsu"])
    try:
        for p, cell in visit_order(cells, max(c["visits"] for c in cells)):
            ok = None if a.no_gate else idle_gate(a.gate_timeout, total_limit=a.cpu_limit)
            ctl = sl.control_snapshot()
            sl.append_jsonl(bench, {**({"smoke": True} if a.smoke else {}), "kind": "CONTROL", "cell": cell["id"], "pass": p, "attempt": 1,
                                    "idle_gate_pass": ok, "cpu_limit": a.cpu_limit, "gap": a.gap,
                                    **({"gate": "skipped"} if a.no_gate else {"gate": "failed"} if ok is False else {}), **ctl})
            if ok is False:
                report_empty_visits(empty)
                sys.exit("idle gate never passed; stopping")
            if not run_visit(cell, a.run_id, p, ctl, bench, smoke=a.smoke, gap=a.gap,
                             gate=None if a.no_gate else (lambda: idle_gate(a.gate_timeout, total_limit=a.cpu_limit)),
                             cpu_limit=a.cpu_limit):
                empty.append((cell["id"], p))
            time.sleep(a.gap)
    finally:
        caffeinate.send_signal(signal.SIGTERM)
    sys.exit(report_empty_visits(empty))


if __name__ == "__main__":
    main()
