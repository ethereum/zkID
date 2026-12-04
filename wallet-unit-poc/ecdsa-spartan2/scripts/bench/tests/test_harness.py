import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import layout
import peakmem
import stage_generic_all
import argparse
import run_matrix
import stage
import stage_sc
import stagelib as sl
from test_constraints import r1cs_bytes

_BENCH_ROOT = tempfile.TemporaryDirectory()
os.environ["OPENACPLUS_BENCH_ROOT"] = _BENCH_ROOT.name


class Layout(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.r1cs = os.path.join(self.tmp, "c.r1cs")
        with open(self.r1cs, "wb") as f:
            f.write(r1cs_bytes(100, 1, 4, 10, 50, 20))
        self.sym = os.path.join(self.tmp, "c.sym")

    def write_sym(self, names, idx0=10):
        with open(self.sym, "w") as f:
            f.write("1,1,0,main.expressionResult\n")
            for i, n in enumerate(names):
                f.write(f"{i + 2},{idx0 + i},0,{n}\n")
            f.write("99,-1,0,main.other\n")

    def show_names(self, rev):
        names = ["main.deviceKeyX", "main.deviceKeyY", "main.claimValues[0]", "main.claimValues[1]",
                 "main.claimIdentifierHashes[0]", "main.claimIdentifierHashes[1]", "main.issuerKeyX", "main.issuerKeyY"]
        return names + (["main.revocationValue[0]", "main.revocationValue[1]"] if rev else [])

    def test_show_layout_with_revocation_in_shared_order(self):
        self.write_sym(self.show_names(True))
        lo = layout.derive("show", self.sym, self.r1cs, 2)
        self.assertEqual(lo["shared"], list(range(10, 20)))
        self.assertEqual(lo["num_public"], 5)

    def test_revocation_group_is_required(self):
        self.write_sym(self.show_names(False))
        with self.assertRaises(ValueError):
            layout.derive("show", self.sym, self.r1cs, 2)

    def test_missing_revocation_group_is_named_in_the_error(self):
        self.write_sym(self.show_names(False))
        with self.assertRaises(ValueError) as cm:
            layout.derive("show", self.sym, self.r1cs, 2)
        msg = str(cm.exception)
        self.assertIn("main.revocationValue[0]", msg)
        self.assertIn("main.revocationValue[1]", msg)
        self.assertNotIn("main.issuerKeyX", msg)

    def test_pre_rename_revocation_names_do_not_satisfy_the_group(self):
        self.write_sym(self.show_names(False) + ["main.revocationCommitment[0]", "main.revocationCommitment[1]"])
        with self.assertRaises(ValueError):
            layout.derive("show", self.sym, self.r1cs, 2)

    def test_prepare_revocation_group_is_required(self):
        names = ["main.KeyBindingX", "main.KeyBindingY", "main.normalizedClaimValues[0]",
                 "main.normalizedClaimValues[1]", "main.claimIdentifierHashes[0]", "main.claimIdentifierHashes[1]",
                 "main.pubKeyX", "main.pubKeyY"]
        self.write_sym(names)
        with self.assertRaises(ValueError) as cm:
            layout.derive("prepare", self.sym, self.r1cs, 2)
        self.assertIn("main.RevocationValue[0]", str(cm.exception))

    def test_missing_required_signal_fails(self):
        self.write_sym(self.show_names(False)[:-1])
        with self.assertRaises(ValueError):
            layout.derive("show", self.sym, self.r1cs, 2)

    def test_removed_signal_fails(self):
        with open(self.sym, "w") as f:
            f.write("1,-1,0,main.deviceKeyX\n")
        with self.assertRaises(ValueError):
            layout.sym_indices(self.sym, ["main.deviceKeyX"])

    def test_prepare_names(self):
        names = [n for n, in [(x,) for x in ["main.KeyBindingX", "main.KeyBindingY", "main.normalizedClaimValues[0]",
                 "main.normalizedClaimValues[1]", "main.claimIdentifierHashes[0]", "main.claimIdentifierHashes[1]",
                 "main.pubKeyX", "main.pubKeyY", "main.RevocationValue[0]", "main.RevocationValue[1]"]]]
        self.write_sym(names)
        self.assertEqual(layout.derive("prepare", self.sym, self.r1cs, 2)["shared"], list(range(10, 20)))


class Gate(unittest.TestCase):
    def test_idle(self):
        self.assertEqual(run_matrix.gate_failures([(1.0, "/bin/zsh"), (20.0, "Safari")]), [])

    def test_forbidden_any(self):
        self.assertTrue(run_matrix.gate_failures([(0.0, "/usr/bin/cargo build")]))
        self.assertTrue(run_matrix.gate_failures([(0.0, "qemu-system-aarch64 -m 4g")]))

    def test_threshold_processes(self):
        self.assertEqual(run_matrix.gate_failures([(4.0, "/x/circom --wasm")]), [])
        self.assertTrue(run_matrix.gate_failures([(6.0, "/x/circom --wasm")]))
        self.assertTrue(run_matrix.gate_failures([(6.0, "gradle daemon")]))

    def test_total_cpu(self):
        self.assertTrue(run_matrix.gate_failures([(60.0, "a"), (50.0, "b")]))

    def test_resolve_gap(self):
        import tempfile, json as _json, os as _os
        with tempfile.TemporaryDirectory() as d:
            p = _os.path.join(d, "gap-overrides.json")
            self.assertEqual(run_matrix.resolve_gap("w2-v6", None, p), 30.0)
            _json.dump({"w2-v6": 10}, open(p, "w"))
            self.assertEqual(run_matrix.resolve_gap("w2-v6", None, p), 10.0)
            self.assertEqual(run_matrix.resolve_gap("sc-v6", None, p), 30.0)
            self.assertEqual(run_matrix.resolve_gap("w2-v6", 45.0, p), 45.0)

    def test_cpu_limit_raises_total_cap_only(self):
        busy = [(60.0, "a"), (50.0, "b")]
        self.assertTrue(run_matrix.idle_gate(60, sleep=lambda s: None, snapshot=lambda: busy, thermal=lambda: 0, total_limit=300.0))
        self.assertFalse(run_matrix.idle_gate(-1, sleep=lambda s: None, snapshot=lambda: busy, thermal=lambda: 0))
        self.assertFalse(run_matrix.idle_gate(-1, sleep=lambda s: None, snapshot=lambda: [(0, "cargo")], thermal=lambda: 0, total_limit=300.0))

    def test_needs_two_passing_checks(self):
        snaps = iter([[(0, "a")], [(0, "cargo")], [(0, "a")], [(0, "a")]])
        self.assertTrue(run_matrix.idle_gate(60, sleep=lambda s: None, snapshot=lambda: next(snaps), thermal=lambda: 0))

    def test_gate_times_out(self):
        self.assertFalse(run_matrix.idle_gate(-1, sleep=lambda s: None, snapshot=lambda: [(0, "cargo")], thermal=lambda: 0))


class Order(unittest.TestCase):
    def test_round_robin_reversed_on_odd_passes(self):
        cells = [{"id": "a", "visits": 3}, {"id": "b", "visits": 3}, {"id": "c", "visits": 2}]
        got = [(p, c["id"]) for p, c in run_matrix.visit_order(cells, 3)]
        self.assertEqual(got, [(0, "a"), (0, "b"), (0, "c"), (1, "c"), (1, "b"), (1, "a"), (2, "a"), (2, "b")])


class Retry(unittest.TestCase):
    class R:
        def __init__(self, rc, err=""):
            self.returncode, self.stderr = rc, err

    def run_it(self, codes):
        tmp = tempfile.mkdtemp()
        bench = os.path.join(tmp, "bench.jsonl")
        it = iter(codes)
        cell = {"id": "c", "stage": "x/y", "visits": 1}
        ctl = {"power": "ac", "therm": 100}

        def runner(cmd, **kw):
            out = cmd[cmd.index("--out") + 1]
            rc = next(it)
            with open(out, "w") as f:
                f.write(json.dumps({"kind": "ITER", "attempt_rc": rc}) + "\n")
            return self.R(rc, "bus error")

        self.sleeps = []
        kept = run_matrix.run_visit(cell, "r", 0, ctl, bench, runner=runner, sleep=self.sleeps.append)
        return kept, sl.read_jsonl(bench) if os.path.exists(bench) else []

    def test_signal_kill_is_retried_and_rows_dropped(self):
        kept, rows = self.run_it([-10, -10, 0])
        self.assertTrue(kept)
        self.assertEqual([r["kind"] for r in rows], ["CRASH", "CONTROL", "CRASH", "CONTROL", "ITER"])
        self.assertEqual(rows[-1]["attempt_rc"], 0)

    def test_gives_up_after_six_crashes(self):
        self.assertEqual(run_matrix.MAX_ATTEMPTS, 6)
        kept, rows = self.run_it([-10] * 6)
        self.assertFalse(kept)
        self.assertEqual([r["attempt"] for r in rows if r["kind"] == "CRASH"], [1, 2, 3, 4, 5, 6])
        self.assertEqual(self.sleeps, [run_matrix.CRASH_WAIT] * 5)

    def test_a_slow_nonzero_exit_is_not_retried(self):
        kept, rows = self.run_it([1])
        self.assertTrue(kept)
        self.assertEqual([r["kind"] for r in rows], ["ITER"])

    def test_empty_visits_are_reported_and_fail_the_run(self):
        import io
        out = io.StringIO()
        self.assertEqual(run_matrix.report_empty_visits([("A2-combined-4k", 2), ("W-ge_true", 0)], out), 1)
        self.assertIn("A2-combined-4k pass 2", out.getvalue())
        self.assertIn("W-ge_true pass 0", out.getvalue())
        self.assertEqual(run_matrix.report_empty_visits([], io.StringIO()), 0)

    def test_plain_failure_keeps_rows(self):
        kept, rows = self.run_it([1])
        self.assertTrue(kept)
        self.assertEqual(rows[0]["kind"], "ITER")


class Parsers(unittest.TestCase):
    def test_time_l(self):
        s = "        3.21 real         2.10 user         0.50 sys\n  734003200  maximum resident set size\n  800000000  peak memory footprint\n"
        self.assertEqual(sl.parse_time_l(s), {"max_rss_bytes": 734003200, "peak_footprint_bytes": 800000000, "wall_s": 3.21})

    def test_pmset(self):
        self.assertEqual(sl.parse_pmset_therm("CPU_Scheduler_Limit = 100\nCPU_Speed_Limit = 80"), 80)
        self.assertEqual(sl.parse_pmset_therm("No thermal warning level has been recorded"), 100)
        self.assertEqual(sl.parse_pmset_power("Now drawing from 'AC Power'"), "ac")
        self.assertEqual(sl.parse_pmset_power("Now drawing from 'Battery Power'"), "battery")
        self.assertTrue(sl.parse_low_power(" lowpowermode         1"))

    def test_otool_filter(self):
        out = "/x/bin:\n\t/usr/lib/libSystem.B.dylib (compat 1.0)\n\t/opt/a/libfr.dylib (compat 0.0)\n\t@rpath/libz.dylib (x)\n"
        self.assertEqual(stage.external_dylibs(out), ["/opt/a/libfr.dylib", "@rpath/libz.dylib"])

    def test_bundle_resolves_rpath_dependencies(self):
        import shutil
        otool = shutil.which("otool")
        if not otool:
            self.skipTest("no otool")
        tmp = tempfile.mkdtemp()
        # /bin/ls links only system libraries, so bundling it copies no dylibs.
        d = os.path.join(tmp, "cell")
        os.makedirs(d)
        self.assertEqual(stage.bundle_binary("/bin/ls", d, libdirs=[]), 0)
        self.assertTrue(os.path.exists(os.path.join(d, sl.BIN_NAME)))


class Roots(unittest.TestCase):
    roots = {"issuerRoot": str((7 << 128) + 9), "revocationRoot": str((3 << 128) + 4)}

    def expected(self, rev_hi=3):
        return {"show_public": ["1", "7", "9", str(rev_hi), "4", "x"], "prepare_public": []}

    def test_matching_roots_pass(self):
        e = stage.apply_registry_roots(self.expected(), self.roots, 20)
        self.assertEqual(e["show_public"][1:5], ["7", "9", "3", "4"])

    def test_circuit_root_mismatch_fails(self):
        with self.assertRaises(RuntimeError):
            stage.apply_registry_roots(self.expected(rev_hi=5), self.roots, 20)

    def test_revocation_root_ignored_without_tree(self):
        stage.apply_registry_roots(self.expected(rev_hi=5), self.roots, 0)


class Files(unittest.TestCase):
    def test_hardlink_shares_inode(self):
        tmp = tempfile.mkdtemp()
        src = os.path.join(tmp, "a.key")
        open(src, "w").write("k")
        store = os.path.join(tmp, "store")
        d1 = stage.stage_key(src, os.path.join(tmp, "c1", "k"), store)
        d2 = stage.stage_key(src, os.path.join(tmp, "c2", "k"), store)
        self.assertEqual(d1, d2)
        self.assertEqual(os.stat(os.path.join(tmp, "c1", "k")).st_ino, os.stat(os.path.join(tmp, "c2", "k")).st_ino)


def committed_cells(name):
    with open(os.path.join(os.path.dirname(__file__), "..", "matrices", f"{name}.json")) as f:
        return json.load(f)["cells"]


class Matrices(unittest.TestCase):
    def test_visits_and_ids(self):
        m = {k: committed_cells(k) for k in ("A1", "A2", "S-D", "S-P", "S-MT", "S-B", "W")}
        ids = [c["id"] for cells in m.values() for c in cells]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(c["visits"] == 6 for c in m["A1"]))
        self.assertTrue(all(c["visits"] == 4 for k in ("A2", "S-D", "S-P", "S-MT", "S-B", "W") for c in m[k]))
        self.assertTrue(all(c["warm"] == 5 for cells in m.values() for c in cells))

    def test_a1_is_2k_only_and_has_no_v1(self):
        self.assertEqual([c["id"] for c in committed_cells("A1")],
                         [f"A1-{cfg}-2k" for cfg in ("main", "issuer", "revocation", "combined", "headline")])
        self.assertEqual([c["id"] for c in committed_cells("A2")], ["A2-combined-4k"])

    def test_sd_adds_the_d8_r12_cell(self):
        self.assertIn("S-D-sd_d8_r12", [c["id"] for c in committed_cells("S-D")])

    def test_w_cells_are_the_request_types(self):
        w = committed_cells("W")
        self.assertEqual([c["id"] for c in w], ["W-w2", "W-w1", "W-eq_true", "W-eq_false", "W-le_true", "W-le_false", "W-ge_true", "W-ge_false"])
        self.assertEqual({c["cmd"] for c in w if c["id"] != "W-w2"}, {"run"})
        self.assertEqual(w[0]["cmd"], "generic")


if __name__ == "__main__":
    unittest.main()


class PathLens(unittest.TestCase):
    def write(self, obj):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "show.json")
        json.dump(obj, open(p, "w"))
        return d, p

    def test_reads_depths_as_ints_from_strings_or_lists(self):
        _, p = self.write({"issuerTreeDepth": "8", "revocationDepth": ["11"]})
        self.assertEqual(sl.path_lens(p), (8, 11))

    def test_absent_trees_are_zero(self):
        _, p = self.write({"messageHash": "1"})
        self.assertEqual(sl.path_lens(p), (0, 0))


class Smoke(unittest.TestCase):
    cell = {"id": "c", "stage": "x/y", "visits": 1}
    ctl = {"power": "ac", "therm": 100}

    def test_smoke_output_is_not_under_runs(self):
        self.assertIn("/smoke/r1/", run_matrix.bench_path("r1", True))
        self.assertIn("/runs/r1/", run_matrix.bench_path("r1", False))

    def test_smoke_flag_reaches_the_binary_only_when_asked(self):
        on = run_matrix.build_cmd(self.cell, "r", "o", 0, self.ctl, smoke=True)[0]
        off = run_matrix.build_cmd(self.cell, "r", "o", 0, self.ctl)[0]
        self.assertIn("--smoke", on)
        self.assertNotIn("--smoke", off)

    def test_crash_rows_are_marked(self):
        tmp = tempfile.mkdtemp()
        bench = os.path.join(tmp, "b.jsonl")
        runner = lambda cmd, **kw: Retry.R(-10, "x")
        run_matrix.run_visit(self.cell, "r", 0, self.ctl, bench, runner=runner, smoke=True, sleep=lambda s: None)
        self.assertTrue(all(r["smoke"] for r in sl.read_jsonl(bench)))


class DryRun(unittest.TestCase):
    def smoke_dir(self):
        d = tempfile.mkdtemp()
        rows = [{"kind": "CONTROL", "cell": "a"},
                {"kind": "ITER", "phase": "cold", "step": "key_load_prepare", "wall_us": 2_000_000},
                {"kind": "ITER", "phase": "warm", "step": "prepare_total", "wall_us": 1_000_000},
                {"kind": "ITER", "phase": "warm", "step": "present_total", "wall_us": 500_000},
                {"kind": "ITER", "phase": "warm", "step": "verify_total", "wall_us": 500_000},
                {"kind": "DONE"}]
        for r in rows:
            sl.append_jsonl(os.path.join(d, "s1", "bench.jsonl"), r)
        return d

    def test_estimates_and_unknown_cells(self):
        cells = [{"id": "a", "visits": 2, "warm": 5}, {"id": "b", "visits": 1, "warm": 5}]
        lines, total, unknown = run_matrix.dry_run(cells, gap=30, smoke_dir=self.smoke_dir())
        self.assertEqual(lines[0], "pass 0 a 24s")  # 2 + 6 * 2 + 10
        self.assertEqual([ln.split()[2] for ln in lines], ["a", "b", "a"])
        self.assertEqual(unknown, ["b"])
        self.assertEqual(total, 2 * (24 + 40) + (0 + 40))

    def test_stamp_commit_records_head_and_binary_hash(self):
        d = tempfile.mkdtemp()
        m, b = os.path.join(d, "meta.json"), os.path.join(d, "bin")
        json.dump({"commit": "old"}, open(m, "w"))
        open(b, "w").write("x")
        sha = stage.stamp_commit(m, os.path.dirname(os.path.abspath(__file__)), b)
        meta = json.load(open(m))
        self.assertEqual((meta["commit"], meta["bench_sha"]), (sha, sha))
        self.assertEqual(meta["binary_sha256"], sl.sha256_file(b))


class ReviewFixes(unittest.TestCase):
    def test_thermal_pressure_parse_and_gate(self):
        self.assertEqual(sl.parse_thermal_pressure("com.apple.system.thermalpressurelevel 2"), 2)
        self.assertIsNone(sl.parse_thermal_pressure("nothing"))
        self.assertTrue(run_matrix.gate_failures([(0, "a")], thermal=1))
        self.assertEqual(run_matrix.gate_failures([(0, "a")], thermal=0), [])
        snaps = [[(0, "a")]] * 4
        levels = iter([1, 0, 0, 0])
        it = iter(snaps)
        self.assertTrue(run_matrix.idle_gate(60, sleep=lambda s: None, snapshot=lambda: next(it), thermal=lambda: next(levels)))
        self.assertFalse(run_matrix.idle_gate(-1, sleep=lambda s: None, snapshot=lambda: [(0, "a")], thermal=lambda: 2))

    def test_overrides_need_smoke(self):
        ns = lambda **k: argparse.Namespace(**{"warm": None, "visits": None, "no_gate": False, "smoke": False, **k})
        run_matrix.require_smoke_for_overrides(ns())
        run_matrix.require_smoke_for_overrides(ns(warm=1, no_gate=True, smoke=True))
        for bad in (ns(warm=1), ns(visits=1), ns(no_gate=True)):
            with self.assertRaises(SystemExit):
                run_matrix.require_smoke_for_overrides(bad)

    def test_retry_waits_gates_and_writes_control(self):
        tmp = tempfile.mkdtemp()
        bench = os.path.join(tmp, "b.jsonl")
        codes = iter([-10, 0])
        slept, gated = [], []

        def runner(cmd, **kw):
            out = cmd[cmd.index("--out") + 1]
            open(out, "w").write(json.dumps({"kind": "DEVICE", "attempt": json.loads(cmd[cmd.index("--extra") + 1])["attempt"]}) + "\n")
            return Retry.R(next(codes), "x")

        run_matrix.run_visit({"id": "c", "stage": "x/y", "visits": 1}, "r", 0, {"power": "ac", "therm": 100}, bench, runner=runner, gap=30,
                             gate=lambda: gated.append(1) or True, sleep=slept.append, snapshot=lambda: {"power": "ac", "therm": 100, "thermal_pressure": 0})
        rows = sl.read_jsonl(bench)
        self.assertEqual([r["kind"] for r in rows], ["CRASH", "CONTROL", "DEVICE"])
        self.assertEqual((slept, gated), ([30], [1]))
        self.assertEqual((rows[1]["attempt"], rows[1]["idle_gate_pass"], rows[2]["attempt"]), (2, True, 2))

    def test_peakmem_provenance(self):
        prov = peakmem.provenance({"commit": "abc", "binary_sha256": "h", "d_iss": 8, "d_rev": 20, "config": "combined"}, "cmd", 18)
        row = peakmem.peak_row("cell", "combined", "prepare", 1, {"max_rss_bytes": 1}, prov)
        for k in ("commit", "binary_sha256", "command", "d_iss", "d_rev", "threads", "config"):
            self.assertIn(k, row)

    def test_generic_meta_and_cells(self):
        tmp = tempfile.mkdtemp()
        r1 = os.path.join(tmp, "a.r1cs")
        open(r1, "wb").write(b"x")
        row = {"r1cs_path": r1, "show_params": [2, 2, 8, 64, 8, 20], "population": {"issuers": 256, "revoked": 5}, "workload": "w1",
               "roots_match_circuit": True, "commit": "abc1234"}
        eco = os.path.join(tmp, "combined", "wallet-unit-poc", "ecdsa-spartan2")
        os.makedirs(eco)
        with open(os.path.join(eco, "Cargo.lock"), "w") as f:
            f.write('[[package]]\nname = "spartan2"\nversion = "0.4.0"\nsource = "git+https://example.com/Spartan2.git?branch=b#d687dbb6aaaa"\n')
        patch = mock.patch.dict(os.environ, {"OPENACPLUS_WORKTREES": tmp})
        patch.start()
        self.addCleanup(patch.stop)
        show = stage_generic_all.build_meta(row, "show", os.path.join(tmp, "none.json"))
        self.assertEqual((show["d_rev"], show["roots_source"], show["circuit_commit"]), (20, "registry", "abc1234"))
        self.assertEqual(show["spartan2_rev"], "d687dbb")
        prep = stage_generic_all.build_meta(row, "prepare", os.path.join(tmp, "none.json"))
        self.assertEqual((prep["show_params"], prep["population"], prep["workload"], prep["linked"]), (None, None, None, False))
        names = [c for r in ("A1", "S-D") for c, _, _ in stage_generic_all.cells_for({"cell": "sn_show_n2", "matrix_id": r, "workload": "w1"})]
        self.assertEqual(names, ["S-D-sn_show_n2"])
        w2 = {"cell": "smt_c_m4_t7", "matrix_id": "W", "workload": "w2"}
        self.assertEqual(stage_generic_all.cells_for(w2), [("W-w2", "show", 2)])
        self.assertEqual(stage_generic_all.cells_for(dict(w2, matrix_id="S-MT", workload="w3")), [("S-MT-smt_c_m4_t7", "show", 2)])
        self.assertEqual(stage_generic_all.cells_for({"cell": "sn_jwt_n8", "matrix_id": "S-N", "workload": "w1"}), [])
        row = dict(row, circuit_commit="deadbee", input_sha256="aa", wtns_sha256="bb")
        self.assertEqual(stage_generic_all.build_meta(row, "show", os.path.join(tmp, "none.json"))["wtns_sha256"], "bb")
        self.assertEqual(stage_generic_all.build_meta(row, "show", os.path.join(tmp, "none.json"))["circuit_commit"], "deadbee")

    def test_every_sd_point_is_generic_and_includes_8_20(self):
        sd = committed_cells("S-D")
        self.assertIn("S-D-sn_show_n2", [c["id"] for c in sd])
        self.assertTrue(all(c["cmd"] == "generic" for c in sd))


class DataReviewItems(unittest.TestCase):
    def test_chain_stages_one_credential_size_per_config(self):
        import stage_all
        self.assertEqual([c for _, c, _, _ in stage_all.chain_cells()],
                         ["A1-main-2k", "A1-issuer-2k", "A1-revocation-2k", "A1-combined-2k", "A2-combined-4k"])


class DriverGaps(unittest.TestCase):
    def test_peakmem_smoke_paths_size_and_marking(self):
        self.assertIn("/smoke/peakmem.jsonl", peakmem.default_out(True))
        self.assertNotIn("/smoke/", peakmem.default_out(False))
        cmd = peakmem.time_cmd("b", "d", "prepare", "o", "r", "1k", smoke=True)
        self.assertEqual(cmd[cmd.index("--size") + 1], "1k")
        self.assertIn("--smoke", cmd)
        self.assertNotIn("--smoke", peakmem.time_cmd("b", "d", "prepare", "o", "r"))
        self.assertTrue(peakmem.peak_row("c", "x", "p", 1, {}, smoke=True)["smoke"])
        self.assertNotIn("smoke", peakmem.peak_row("c", "x", "p", 1, {}))

    def run_retry(self, gate_results):
        tmp = tempfile.mkdtemp()
        bench = os.path.join(tmp, "b.jsonl")
        codes = iter([-10, 0])
        slept, devices = [], []
        gates = iter(gate_results)

        def runner(cmd, **kw):
            devices.append(json.loads(cmd[cmd.index("--extra") + 1]))
            open(cmd[cmd.index("--out") + 1], "w").write("")
            return Retry.R(next(codes), "x")

        run_matrix.run_visit({"id": "c", "stage": "x/y", "visits": 1}, "r", 0, {"power": "ac", "therm": 100}, bench, runner=runner, gap=30,
                             gate=lambda: next(gates), sleep=slept.append, snapshot=lambda: {"power": "ac", "therm": 100, "thermal_pressure": 0})
        return [r for r in sl.read_jsonl(bench) if r["kind"] == "CONTROL"], slept, devices

    def test_failed_regate_waits_once_more_and_never_claims_a_pass(self):
        controls, slept, devices = self.run_retry([False, False])
        self.assertEqual([c["idle_gate_pass"] for c in controls], [False, False])
        self.assertEqual(controls[-1]["gate"], "failed")
        self.assertEqual(slept, [30, 30])
        self.assertEqual(devices[-1]["gate"], "failed")

    def test_second_regate_pass_runs_cleanly(self):
        controls, slept, devices = self.run_retry([False, True])
        self.assertEqual([c["idle_gate_pass"] for c in controls], [False, True])
        self.assertNotIn("gate", controls[-1])
        self.assertNotIn("gate", devices[-1])


class GuardGaps(unittest.TestCase):
    def ns(self, **k):
        return argparse.Namespace(**{"warm": None, "visits": None, "no_gate": False, "smoke": False, **k})

    def test_zero_overrides_still_need_smoke(self):
        for bad in (self.ns(warm=0), self.ns(visits=0)):
            with self.assertRaises(SystemExit):
                run_matrix.require_smoke_for_overrides(bad)
        run_matrix.require_smoke_for_overrides(self.ns(warm=0, visits=0, smoke=True))

    def test_unreadable_thermal_level_is_not_nominal(self):
        self.assertTrue(run_matrix.gate_failures([(0, "a")], thermal=None))
        self.assertFalse(run_matrix.idle_gate(-1, sleep=lambda s: None, snapshot=lambda: [(0, "a")], thermal=lambda: None))


class ProductParams(unittest.TestCase):
    def test_show_and_jwt_params_per_config(self):
        self.assertEqual(sl.product_params("headline", "2k"), ([2, 2, 8, 64, 8, 20], [2048, 2000, 4, 50, 128]))
        self.assertEqual(sl.product_params("main", "1k")[0], [2, 2, 8, 64])
        self.assertIsNone(sl.product_params("v1", "8k")[0])
        self.assertEqual(sl.product_params("combined", "4k")[1][0], 4096)


class RootLayout(unittest.TestCase):
    iss, rev, exc = str((7 << 128) + 9), str((3 << 128) + 4), str((5 << 128) + 6)
    roots = {"issuerRoot": iss, "revocationRoot": rev, "exclusionRoot": exc}

    def test_parse(self):
        self.assertEqual(stage.parse_root_layout("issuerRoot:1,revocationRoot:3,exclusionRoot:5"),
                         {"issuerRoot": 1, "revocationRoot": 3, "exclusionRoot": 5})
        self.assertEqual(stage.parse_root_layout("exclusionRoot:1"), {"exclusionRoot": 1})

    def test_parse_rejects_bad_layouts(self):
        for bad in ("issuerRoot", "issuerRoot:x", "fooRoot:1", "issuerRoot:1,issuerRoot:3", "issuerRoot:1,revocationRoot:2", "issuerRoot:0"):
            with self.assertRaises(ValueError, msg=bad):
                stage.parse_root_layout(bad)

    def test_three_registry_layout(self):
        e = {"show_public": ["1", "7", "9", "3", "4", "5", "6", "x"], "prepare_public": []}
        out = stage.apply_registry_roots(e, self.roots, 20, stage.parse_root_layout("issuerRoot:1,revocationRoot:3,exclusionRoot:5"), 20)
        self.assertEqual(out["show_public"][1:7], ["7", "9", "3", "4", "5", "6"])

    def test_exclusion_root_mismatch_fails(self):
        e = {"show_public": ["1", "7", "9", "3", "4", "8", "6", "x"], "prepare_public": []}
        with self.assertRaises(RuntimeError):
            stage.apply_registry_roots(e, self.roots, 20, stage.parse_root_layout("issuerRoot:1,revocationRoot:3,exclusionRoot:5"), 20)

    def test_exclusion_only_layout(self):
        e = {"show_public": ["1", "5", "6", "x"], "prepare_public": []}
        stage.apply_registry_roots(e, {"exclusionRoot": self.exc}, 0, stage.parse_root_layout("exclusionRoot:1"), 20)
        with self.assertRaises(RuntimeError):
            stage.apply_registry_roots({"show_public": ["1", "5", "7", "x"]}, {"exclusionRoot": self.exc}, 0, {"exclusionRoot": 1}, 20)

    def test_layout_skips_trees_of_depth_zero(self):
        e = {"show_public": ["1", "7", "9", "99", "99", "x"]}
        stage.apply_registry_roots(e, self.roots, 0, {"issuerRoot": 1, "revocationRoot": 3, "exclusionRoot": 5}, 0)

    def test_default_layout_is_unchanged(self):
        e = {"show_public": ["1", "7", "9", "3", "4", "x"], "prepare_public": []}
        self.assertEqual(stage.apply_registry_roots(e, self.roots, 20)["show_public"][1:5], ["7", "9", "3", "4"])


class ShowParamsSC(unittest.TestCase):
    def test_new_configs(self):
        self.assertEqual(sl.product_params("reg47", "2k")[0], [2, 4, 7, 64, 8, 20])
        self.assertEqual(sl.product_params("gp47", "2k")[0], [2, 4, 7, 64])
        self.assertEqual(sl.product_params("excl", "2k"), ([2, 2, 8, 64, 8, 20, 20], [2048, 2000, 4, 50, 128]))
        self.assertEqual(sl.product_params("excl0", "2k")[0], [2, 2, 8, 64, 20])

    def test_scenario_configs_map_to_sc_worktrees(self):
        with mock.patch.dict(os.environ, {"OPENACPLUS_WORKTREES": "/w"}):
            self.assertEqual(sl.worktree("gp47"), "/w/sc-gp47")
            self.assertEqual(sl.worktree("excl0"), "/w/sc-excl0")
            self.assertEqual(sl.worktree("variant"), "/w/combined")
            self.assertEqual(sl.worktree("main"), "/w/main")


class ExclusionFields(unittest.TestCase):
    def test_excl_path_len_and_population(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.json")
        json.dump({"issuerTreeDepth": "8", "revocationDepth": "20", "exclusionDepth": "20"}, open(p, "w"))
        self.assertEqual(sl.excl_path_len(p), 20)
        self.assertEqual(sl.path_lens(p), (8, 20))
        json.dump({"messageHash": "1"}, open(p, "w"))
        self.assertEqual(sl.excl_path_len(p), 0)
        self.assertEqual(sl.population_from_roots({"issuers": 256, "revoked": 1046528, "excluded": 1046528, "seed": 1}),
                         {"issuers": 256, "revoked": 1046528, "excluded": 1046528})
        self.assertEqual(sl.population_from_roots({"issuers": 256, "revoked": 5}), {"issuers": 256, "revoked": 5})
        self.assertEqual(sl.population_from_roots({"excluded": 7}), {"excluded": 7})
        self.assertIsNone(sl.population_from_roots({"seed": 1}))


SC_IDS = ["SC-ctl-headline", "SC-ctl-main", "SC-headline-pid", "SC-main-pid", "SC-reg47-br", "SC-reg47-inc",
          "SC-gp47-br", "SC-gp47-inc", "SC-excl-pid", "SC-excl0-pid"]


class SCMatrices(unittest.TestCase):
    def test_sc_cells(self):
        cells = committed_cells("SC")
        self.assertEqual([c["id"] for c in cells], SC_IDS)
        for c in cells:
            self.assertEqual((c["cmd"], c["matrix_id"], c["visits"], c["warm"], c["args"]), ("run", "SC", 6, 5, ["--size", "2k"]))
            self.assertEqual(c["stage"], f"sc/{c['id']}")

    def test_pm_sc_cells(self):
        cells = committed_cells("PM-SC")
        self.assertEqual([c["stage"] for c in cells], ["sc/SC-excl-pid", "sc/SC-excl0-pid", "sc/SC-reg47-inc"])
        for c in cells:
            self.assertEqual((c["cmd"], c["visits"], c["phases"]), ("peakmem", 3, ["prepare", "present", "verify", "online"]))
            self.assertIn(c["stage"].split("/")[1], stage_sc.CELLS)

    def test_ids_do_not_collide_with_published_cells(self):
        published = {c["id"] for k in ("A1", "A2", "S-B", "S-D", "S-MT", "S-P", "W") for c in committed_cells(k)}
        self.assertFalse(published & {c["id"] for k in ("SC", "PM-SC") for c in committed_cells(k)})


class StageSC(unittest.TestCase):
    def test_table_matches_matrix_order(self):
        self.assertEqual(list(stage_sc.CELLS), SC_IDS)

    def test_every_cell_is_sc_prefixed_and_described(self):
        for cid, c in stage_sc.CELLS.items():
            self.assertTrue(cid.startswith("SC-"))
            self.assertIn(c["fixture"], ("F_def", "F_pid", "F_inc"))
            self.assertIn(c["request"], ("R-AGE", "R-BR", "R-INC", "R-EXCL"))
            self.assertIn(c["kind"], ("clone", "build"))
            if c.get("layout"):
                lay = stage.parse_root_layout(c["layout"])
                self.assertEqual("exclusionRoot" in lay, c.get("d_excl", 0) > 0)
                self.assertEqual("revocationRoot" in lay, c.get("d_rev", 0) > 0)

    def test_clones_name_published_base_cells(self):
        bases = {c["base"] for c in stage_sc.CELLS.values() if c["kind"] == "clone"}
        self.assertEqual(bases, {"headline/A1-headline-2k", "main/A1-main-2k"})

    def test_build_cells_name_a_v6_worktree_and_inputs(self):
        for cid, c in stage_sc.CELLS.items():
            if c["kind"] == "build":
                self.assertTrue(c["worktree"].startswith("sc-"))
                self.assertEqual(sl.WORKTREE_DIR[c["config"]], c["worktree"])
                self.assertTrue(c["base_ref"].startswith("bench/openacplus-v6/"))
                self.assertTrue(c["inputs"])

    def test_guard_refuses_published_ids(self):
        stage_sc.guard("SC-excl-pid")
        for bad in ("A1-headline-2k", "W-w1", "S-B-1", "SC", "../SC-x", "SC-a/b"):
            with self.assertRaises(ValueError, msg=bad):
                stage_sc.guard(bad)

    def test_stage_root_is_a_new_subtree(self):
        self.assertEqual(stage_sc.STAGE_DIR, "sc")
        self.assertNotIn(stage_sc.STAGE_DIR, ("main", "issuer", "revocation", "combined", "headline", "variant", "_store"))

    def test_clone_meta_marks_the_clone_and_keeps_the_rest(self):
        base = {"cell": "A1-main-2k", "matrix_id": "A1", "keys_sha256": {"k": "x"}, "config": "main"}
        m = stage_sc.clone_meta(base, "SC-ctl-main", "A1-main-2k", {"fixture": "F_def"})
        self.assertEqual((m["cell"], m["matrix_id"], m["clone_of"], m["fixture"]), ("SC-ctl-main", "SC", "A1-main-2k", "F_def"))
        self.assertEqual((m["keys_sha256"], m["config"]), ({"k": "x"}, "main"))
        self.assertEqual(base["cell"], "A1-main-2k")

    def test_clone_takes_population_and_registry_hash_from_its_own_roots(self):
        base = {"population": {"issuers": 256, "revoked": 1046528}, "input_sha256_registry": "base"}
        m = stage_sc.registry_meta(dict(base), "newsha", {"issuers": 256, "revoked": 99, "excluded": 7, "issuerRoot": "1"})
        self.assertEqual(m["population"], {"issuers": 256, "revoked": 99, "excluded": 7})
        self.assertEqual(m["input_sha256_registry"], "newsha")
        self.assertNotIn("population", stage_sc.registry_meta(dict(base), "s", {"issuerRoot": "1"}))

    def test_stage_clone_applies_the_registry_meta_of_its_own_roots(self):
        import shutil
        root = sl.bench_root()
        base = sl.cell_dir("headline", "A1-headline-2k")
        inp = os.path.join(root, "scenarios", "inputs", "headline-pid")
        for d in (os.path.join(base, "docs"), inp):
            os.makedirs(d, exist_ok=True)
        for name in ("jwt_input.json", "show_input.json"):
            open(os.path.join(base, "docs", name), "w").close()
        json.dump({"cell": "A1-headline-2k", "population": {"issuers": 256, "revoked": 1046528}, "input_sha256_registry": "base"},
                  open(os.path.join(base, "meta.json"), "w"))
        json.dump({"issuerTreeDepth": "8", "revocationDepth": "20"}, open(os.path.join(inp, "show.json"), "w"))
        json.dump({}, open(os.path.join(inp, "show.jwt.json"), "w"))
        roots = {"issuers": 256, "revoked": 99, "issuerRoot": "5", "revocationRoot": "6"}
        json.dump(roots, open(os.path.join(inp, "show.roots.json"), "w"))

        def fake_emit(cell, size):
            limbs = lambda r: [str(int(r) >> 128), str(int(r) & ((1 << 128) - 1))]
            json.dump({"show_public": ["1", *limbs(5), *limbs(6)], "prepare_public": []}, open(os.path.join(cell, "docs", "expected.json"), "w"))

        try:
            with mock.patch.object(stage, "emit_expected", fake_emit):
                cell = stage_sc.stage_clone("SC-headline-pid", stage_sc.CELLS["SC-headline-pid"])
            meta = json.load(open(os.path.join(cell, "meta.json")))
            self.assertEqual(meta["population"], {"issuers": 256, "revoked": 99})
            self.assertEqual(meta["input_sha256_registry"], meta["input_sha256"]["show"])
            self.assertNotEqual(meta["input_sha256_registry"], "base")
        finally:
            shutil.rmtree(base, ignore_errors=True)
            shutil.rmtree(sl.cell_dir("sc", "SC-headline-pid"), ignore_errors=True)
            shutil.rmtree(inp, ignore_errors=True)

    def test_missing_sources_lists_absent_files(self):
        d = tempfile.mkdtemp()
        self.assertEqual(len(stage_sc.missing_inputs(d, "reg47/inc", roots=True)), 3)
        os.makedirs(os.path.join(d, "reg47", "inc"))
        for n in ("show.json", "show.jwt.json", "show.roots.json"):
            open(os.path.join(d, "reg47", "inc", n), "w").write("{}")
        self.assertEqual(stage_sc.missing_inputs(d, "reg47/inc", roots=True), [])

    def test_provenance_from_a_worktree(self):
        import subprocess
        wt = tempfile.mkdtemp()
        run = lambda *a: subprocess.run(["git", "-C", wt, *a], check=True, capture_output=True)
        run("init", "-q")
        run("config", "user.email", "a@b")
        run("config", "user.name", "n")
        os.makedirs(os.path.join(wt, "wallet-unit-poc", "circom", "circuits"))
        open(os.path.join(wt, "wallet-unit-poc", "circom", "circuits", "x.circom"), "w").write("a")
        run("add", ".")
        run("commit", "-q", "-m", "c1")
        open(os.path.join(wt, "other.txt"), "w").write("b")
        run("add", ".")
        run("commit", "-q", "-m", "c2")
        pv = stage_sc.provenance(wt, "HEAD~1")
        self.assertEqual(set(pv), {"bench_sha", "base_sha", "circuit_commit", "worktree_dirty"})
        self.assertEqual(pv["base_sha"], pv["circuit_commit"])
        self.assertNotEqual(pv["bench_sha"], pv["base_sha"])
        self.assertFalse(pv["worktree_dirty"])
        open(os.path.join(wt, "other.txt"), "w").write("changed")
        self.assertTrue(stage_sc.provenance(wt, "HEAD~1")["worktree_dirty"])

    def test_feature_binary_must_be_the_bench_binary(self):
        d = tempfile.mkdtemp()
        a, b = os.path.join(d, "a"), os.path.join(d, "b")
        open(a, "wb").write(b"xx emit-expected yy")
        open(b, "wb").write(b"other bin")
        self.assertTrue(stage_sc.is_bench_binary(a))
        self.assertFalse(stage_sc.is_bench_binary(b))


class ShapeSC(unittest.TestCase):
    def test_scenario_configs(self):
        import shape_all
        self.assertEqual(shape_all.DEPTHS["gp47"], (0, 0))
        self.assertEqual(shape_all.DEPTHS["reg47"], (8, 20))
        self.assertEqual(shape_all.D_EXCL, {"excl": 20, "excl0": 20})
        self.assertEqual(set(shape_all.VARIANT_OF), {"reg47", "gp47", "excl", "excl0"})

    def test_show_params_by_circuit(self):
        import shape_all
        self.assertEqual(shape_all.show_params("reg47", "show"), [2, 4, 7, 64, 8, 20])
        self.assertEqual(shape_all.show_params("gp47", "show"), [2, 4, 7, 64])
        self.assertEqual(shape_all.show_params("excl", "show_excl"), [2, 2, 8, 64, 8, 20, 20])
        self.assertEqual(shape_all.show_params("excl0", "show_excl"), [2, 2, 8, 64, 20])
        self.assertEqual(shape_all.show_params("excl", "show"), [2, 2, 8, 64, 8, 20])
        self.assertEqual(shape_all.show_params("excl0", "show"), [2, 2, 8, 64])
        self.assertIsNone(shape_all.show_params("reg47", "jwt_2k"))
        self.assertEqual(shape_all.show_params("headline", "show"), [2, 2, 8, 64, 8, 20])

    def test_show_excl_uses_the_show_key(self):
        import shape_all
        self.assertEqual(shape_all.pk_name("2k", "show_excl"), "2k_show_proving.key")
        self.assertEqual(shape_all.pk_name("2k", "show"), "2k_show_proving.key")
        self.assertEqual(shape_all.pk_name("2k", "jwt_2k"), "2k_prepare_proving.key")


class MainWiring(unittest.TestCase):
    """run_matrix.main() with the binary, idle gate and sleeps replaced."""
    R = Retry.R

    def run_main(self, cells, behaviours, gate_results=(True,), extra_args=()):
        import io
        tmp = tempfile.mkdtemp()
        matrix = os.path.join(tmp, "m.json")
        with open(matrix, "w") as f:
            json.dump({"cells": cells}, f)
        run_id = os.path.basename(tmp)
        calls, gate_kwargs = [], []
        beh, gates = iter(behaviours), iter(gate_results)

        def fake_run(cmd, **kw):
            rc, rows = next(beh)
            with open(cmd[cmd.index("--out") + 1], "w") as f:
                f.write("".join(json.dumps(r) + "\n" for r in rows))
            calls.append(cmd)
            return self.R(rc, "")

        def fake_gate(timeout, total_limit=100.0, **kw):
            gate_kwargs.append(total_limit)
            return next(gates)

        err = io.StringIO()
        import types
        shim = types.SimpleNamespace(run=fake_run, Popen=mock.MagicMock())
        with mock.patch.object(run_matrix, "subprocess", shim), \
                mock.patch.object(run_matrix, "idle_gate", fake_gate), \
                mock.patch.object(run_matrix.time, "sleep", lambda s: None), \
                mock.patch.object(sl, "control_snapshot", lambda: {"power": "ac", "therm": 100, "thermal_pressure": 0}), \
                mock.patch.object(sys, "stderr", err):
            with self.assertRaises(SystemExit) as cm:
                run_matrix.main([matrix, "--run-id", run_id, "--smoke", "--warm", "1", "--visits", "1", "--gap", "0", *extra_args])
        rows = sl.read_jsonl(run_matrix.bench_path(run_id, True))
        return cm.exception.code, rows, gate_kwargs, err.getvalue()

    cell = {"id": "c", "stage": "x/y", "visits": 1, "cmd": "run"}
    iter_row = {"kind": "ITER", "ok": True}

    def test_controls_carry_cpu_limit_and_gap_and_the_retry_gate_gets_the_limit(self):
        code, rows, gates, _ = self.run_main([self.cell], [(-10, []), (0, [self.iter_row])], gate_results=(True, True), extra_args=("--cpu-limit", "77"))
        self.assertIn(code, (0, None))
        controls = [r for r in rows if r["kind"] == "CONTROL"]
        self.assertEqual([c["attempt"] for c in controls], [1, 2])
        for c in controls:
            self.assertEqual((c["cpu_limit"], c["gap"]), (77.0, 0.0))
        self.assertEqual(gates, [77.0, 77.0])

    def test_all_crashed_visit_fails_the_run_and_is_listed(self):
        code, rows, _, err = self.run_main([self.cell], [(-10, [])] * run_matrix.MAX_ATTEMPTS, gate_results=[True] * 6)
        self.assertEqual(code, 1)
        self.assertIn("c pass 0", err)

    def test_nonzero_exit_without_rows_counts_as_empty(self):
        code, rows, _, err = self.run_main([self.cell], [(2, [])])
        self.assertEqual(code, 1)
        self.assertIn("c pass 0", err)

    def test_device_row_alone_counts_as_empty(self):
        code, rows, _, err = self.run_main([self.cell], [(2, [{"kind": "DEVICE"}])])
        self.assertEqual(code, 1)
        self.assertIn("c pass 0", err)

    def test_nonzero_exit_with_rows_is_kept(self):
        code, rows, _, err = self.run_main([self.cell], [(1, [self.iter_row])])
        self.assertIn(code, (0, None))
        self.assertEqual([r["kind"] for r in rows if r["kind"] == "ITER"], ["ITER"])

    def test_gate_failure_reports_the_empty_visits_before_exiting(self):
        b = dict(self.cell, id="d")
        code, rows, _, err = self.run_main([self.cell, b], [(2, [])], gate_results=(True, False))
        self.assertIn("never passed", str(code))
        self.assertIn("!!!   c pass 0", err)
