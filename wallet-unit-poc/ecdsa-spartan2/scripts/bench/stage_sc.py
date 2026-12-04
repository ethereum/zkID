#!/usr/bin/env python3
"""Stage the scenario (SC) cells into stage/sc/ from the declarative table below.

Only new `SC-*` ids go into the new `sc` subtree. Published cells are read as clone sources and never modified, and
no key setup runs: keys come from the track worktrees (cloned into _store, never hardlinked to a worktree file).
A cell whose inputs are not there yet is skipped.

  python3 stage_sc.py [--only SC-reg47-inc ...] [--restage]
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys

import stage
import stagelib as sl

STAGE_DIR = "sc"
SIZE = "2k"


def inputs_root():
    return os.path.join(sl.bench_root(), "scenarios", "inputs")


LAYOUT_REG = "issuerRoot:1,revocationRoot:3"

# kind clone: copy a published staged cell (binary, keys, expected) with `cp -c -R`; with `inputs` the cell then gets
#   new inputs and a fresh emit-expected. Controls (no inputs) stay byte-identical to their base.
# kind build: bundle the worktree's binary and keys with the inputs under scenarios/inputs/<inputs>/.
# layout: public index of each root, see stage.parse_root_layout; d_*: tree depths; keys_sha16 (optional): expected show key hashes.
CELLS = {
    "SC-ctl-headline": {"kind": "clone", "base": "headline/A1-headline-2k", "fixture": "F_def", "request": "R-AGE"},
    "SC-ctl-main": {"kind": "clone", "base": "main/A1-main-2k", "fixture": "F_def", "request": "R-AGE"},
    "SC-headline-pid": {"kind": "clone", "base": "headline/A1-headline-2k", "inputs": "headline-pid", "roots": True,
                        "d_iss": 8, "d_rev": 20, "layout": LAYOUT_REG, "fixture": "F_pid", "request": "R-AGE"},
    "SC-main-pid": {"kind": "clone", "base": "main/A1-main-2k", "inputs": "main-pid", "fixture": "F_pid", "request": "R-AGE"},
    "SC-reg47-br": {"kind": "build", "worktree": "sc-reg47", "config": "reg47", "base_ref": "bench/openacplus-v6/headline", "variant_of": "headline",
                    "inputs": "reg47/br", "roots": True, "d_iss": 8, "d_rev": 20, "layout": LAYOUT_REG, "fixture": "F_inc", "request": "R-BR"},
    "SC-reg47-inc": {"kind": "build", "worktree": "sc-reg47", "config": "reg47", "base_ref": "bench/openacplus-v6/headline", "variant_of": "headline",
                     "inputs": "reg47/inc", "roots": True, "d_iss": 8, "d_rev": 20, "layout": LAYOUT_REG, "fixture": "F_inc", "request": "R-INC"},
    "SC-gp47-br": {"kind": "build", "worktree": "sc-gp47", "config": "gp47", "base_ref": "bench/openacplus-v6/main", "variant_of": "main",
                   "inputs": "gp47/br", "fixture": "F_inc", "request": "R-BR"},
    "SC-gp47-inc": {"kind": "build", "worktree": "sc-gp47", "config": "gp47", "base_ref": "bench/openacplus-v6/main", "variant_of": "main",
                    "inputs": "gp47/inc", "fixture": "F_inc", "request": "R-INC"},
    "SC-excl-pid": {"kind": "build", "worktree": "sc-excl", "config": "excl", "base_ref": "bench/openacplus-v6/headline", "variant_of": "headline",
                    "feature": "show-excl", "links": "libwitnesscalc_show_excl.dylib", "inputs": "excl", "roots": True,
                    "d_iss": 8, "d_rev": 20, "d_excl": 20, "layout": "issuerRoot:1,revocationRoot:3,exclusionRoot:5",
                    "fixture": "F_pid", "request": "R-EXCL"},
    "SC-excl0-pid": {"kind": "build", "worktree": "sc-excl0", "config": "excl0", "base_ref": "bench/openacplus-v6/main", "variant_of": "main",
                     "feature": "show-excl", "links": "libwitnesscalc_show_excl.dylib", "inputs": "excl0", "roots": True,
                     "d_excl": 20, "layout": "exclusionRoot:1", "fixture": "F_pid", "request": "R-EXCL"},
}


def guard(cell_id):
    """New cells only: `stage.py product` and a restage delete the cell directory first."""
    if not re.fullmatch(r"SC-[A-Za-z0-9._-]+", cell_id) or ".." in cell_id:
        raise ValueError(f"{cell_id!r} is not a scenario cell id")


def missing_inputs(root, inputs, roots):
    names = ["show.json", "show.jwt.json"] + (["show.roots.json"] if roots else [])
    return [p for p in (os.path.join(root, inputs, n) for n in names) if not os.path.exists(p)]


def provenance(worktree, base_ref):
    """Commits the cell's binary and circuits came from, and whether the tree had uncommitted changes."""
    git = lambda *a: sl.sh(["git", "-C", worktree, *a]).strip()
    return {"bench_sha": git("rev-parse", "--short", "HEAD"), "base_sha": git("rev-parse", "--short", base_ref),
            "circuit_commit": git("log", "-1", "--format=%h", "--", "wallet-unit-poc/circom/circuits"),
            "worktree_dirty": bool(git("status", "--porcelain"))}


def clone_meta(base, cell_id, base_id, extra):
    return {**base, **extra, "cell": cell_id, "matrix_id": "SC", "clone_of": base_id}


def registry_meta(meta, show_sha, roots):
    """Population and registry-input hash of a clone's own roots file, replacing the base cell's."""
    meta.pop("population", None)
    meta.pop("input_sha256_registry", None)
    pop = sl.population_from_roots(roots)
    if pop:
        meta["population"] = pop
    meta["input_sha256_registry"] = show_sha
    return meta


def lib_dirs(eco, dylib=None):
    """Witnesscalc package dirs of every cargo build in the worktree, those holding `dylib` first."""
    found = []
    for pat in ("package/lib", "depends/gmp/package/lib"):
        found += glob.glob(os.path.join(eco, "target", "release", "build", "ecdsa-spartan2-*", "out", "witnesscalc", pat))
    found.sort(key=os.path.getmtime, reverse=True)
    return sorted(found, key=lambda d: not (dylib and os.path.exists(os.path.join(d, dylib))))


def is_bench_binary(path):
    """deps/ also holds the crate's other binaries; only openac_bench has the emit-expected subcommand."""
    with open(path, "rb") as f:
        return b"emit-expected" in f.read()


def locate_binary(eco, links=None):
    """(binary, libdirs): the default build, or the newest deps/ binary that links `links` (a feature build)."""
    if not links:
        return os.path.join(eco, "target", "release", sl.BIN_NAME), None
    cands = [f for f in glob.glob(os.path.join(eco, "target", "release", "deps", f"{sl.BIN_NAME}-*"))
             if "." not in os.path.basename(f) and links in sl.sh(["otool", "-L", f]) and is_bench_binary(f)]
    if not cands:
        raise FileNotFoundError(f"no {sl.BIN_NAME} in {eco} links {links}")
    return max(cands, key=os.path.getmtime), lib_dirs(eco, links)


def check_staged(cell, spec):
    """Standalone start, statement result 1, and the show key hashes the table expects."""
    digest = stage.check_runs_standalone(cell)
    expected = json.load(open(os.path.join(cell, "docs", "expected.json")))
    if expected["show_public"][0] != "1":
        raise RuntimeError(f"{cell}: expressionResult is {expected['show_public'][0]}, not 1")
    meta = json.load(open(os.path.join(cell, "meta.json")))
    for name, want in spec.get("keys_sha16", {}).items():
        if meta["keys_sha256"][name][:16] != want:
            raise RuntimeError(f"{cell}: {name} sha {meta['keys_sha256'][name][:16]} != {want}")
    return digest


def input_paths(spec):
    d = os.path.join(inputs_root(), spec["inputs"])
    return os.path.join(d, "show.jwt.json"), os.path.join(d, "show.json"), os.path.join(d, "show.roots.json") if spec.get("roots") else None


def stage_build(cell_id, spec):
    wt = os.path.join(sl.worktrees(), spec["worktree"])
    eco = os.path.join(wt, "wallet-unit-poc", "ecdsa-spartan2")
    jwt, show, roots = input_paths(spec)
    binary, libs = locate_binary(eco, spec.get("links"))
    extra = {**provenance(wt, spec["base_ref"]), "fixture": spec["fixture"], "request": spec["request"], "variant_of": spec["variant_of"],
             "worktree": spec["worktree"], "binary_source": os.path.relpath(binary, wt), **({"feature": spec["feature"]} if spec.get("feature") else {})}
    argv = ["product", "--worktree", wt, "--config", spec["config"], "--stage-dir", STAGE_DIR, "--cell", cell_id, "--size", SIZE,
            "--jwt-input", jwt, "--show-input", show, "--matrix-id", "SC", "--binary", binary, "--clone-keys",
            "--d-iss", str(spec.get("d_iss", 0)), "--d-rev", str(spec.get("d_rev", 0)), "--d-excl", str(spec.get("d_excl", 0)),
            "--meta", json.dumps(extra)]
    for d in libs or []:
        argv += ["--libdir", d]
    if roots:
        argv += ["--roots", roots]
    if spec.get("layout"):
        argv += ["--root-layout", spec["layout"]]
    stage.main(argv)
    cell = sl.cell_dir(STAGE_DIR, cell_id)
    sl.update_meta(cell, {"binary_sha256": sl.sha256_file(os.path.join(cell, sl.BIN_NAME))})
    return cell


def stage_clone(cell_id, spec):
    base_cfg, base_id = spec["base"].split("/")
    src = sl.cell_dir(base_cfg, base_id)
    cell = sl.cell_dir(STAGE_DIR, cell_id)
    os.makedirs(os.path.dirname(cell), exist_ok=True)
    if subprocess.run(["cp", "-c", "-R", src, cell], capture_output=True).returncode != 0:
        shutil.copytree(src, cell, symlinks=True)
    meta_path = os.path.join(cell, "meta.json")
    meta = clone_meta(json.load(open(meta_path)), cell_id, base_id, {"fixture": spec["fixture"], "request": spec["request"]})
    if spec.get("inputs"):
        jwt, show, roots = input_paths(spec)
        for src_f, name in ((jwt, "jwt_input.json"), (show, "show_input.json")):
            dst = os.path.join(cell, "docs", name)
            os.unlink(dst)
            shutil.copyfile(src_f, dst)
        shutil.rmtree(os.path.join(cell, "state"), ignore_errors=True)
        meta["input_sha256"] = {"jwt": sl.sha256_file(jwt), "show": sl.sha256_file(show)}
        meta["iss_path_len"], meta["rev_path_len"] = sl.path_lens(show)
        meta["roots_source"] = "registry" if roots else "circuit"
        if roots:
            meta["roots_sha256"] = sl.sha256_file(roots)
            meta["roots_layout"] = spec["layout"]
            registry_meta(meta, meta["input_sha256"]["show"], json.load(open(roots)))
        with open(meta_path, "w") as f:
            json.dump(meta, f, indent=1)
        stage.emit_expected(cell, SIZE)
        if roots:
            path = os.path.join(cell, "docs", "expected.json")
            expected = stage.apply_registry_roots(json.load(open(path)), json.load(open(roots)), spec.get("d_rev", 0),
                                                  stage.parse_root_layout(spec["layout"]), spec.get("d_excl", 0))
            json.dump(expected, open(path, "w"))
    else:
        with open(meta_path, "w") as f:
            json.dump(meta, f, indent=1)
    return cell


def stage_cell(cell_id, restage=False):
    """Returns None when staged, else the reason it was skipped."""
    guard(cell_id)
    spec = CELLS[cell_id]
    cell = sl.cell_dir(STAGE_DIR, cell_id)
    if os.path.exists(cell):
        if not restage:
            return "exists (use --restage)"
        shutil.rmtree(cell)
    if spec["kind"] == "clone" and not os.path.isdir(sl.cell_dir(*spec["base"].split("/"))):
        return f"base cell {spec['base']} missing"
    if spec.get("inputs"):
        absent = missing_inputs(inputs_root(), spec["inputs"], spec.get("roots"))
        if absent:
            return "inputs missing: " + " ".join(os.path.relpath(p, inputs_root()) for p in absent)
    if spec["kind"] == "build" and not os.path.exists(os.path.join(sl.worktrees(), spec["worktree"], "wallet-unit-poc", "ecdsa-spartan2", "keys", f"{SIZE}_show_proving.key")):
        return "worktree keys missing"
    cell = stage_build(cell_id, spec) if spec["kind"] == "build" else stage_clone(cell_id, spec)
    print(f"staged {cell} (vk digest {check_staged(cell, spec)})", file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", nargs="*", help="cell ids (default: every cell whose sources exist)")
    ap.add_argument("--restage", action="store_true", help="replace an existing SC cell")
    a = ap.parse_args(argv)
    for cell_id in a.only or CELLS:
        why = stage_cell(cell_id, a.restage)
        if why:
            print(f"skipped {cell_id}: {why}", file=sys.stderr)


if __name__ == "__main__":
    main()
