#!/usr/bin/env python3
"""Write SHAPE rows (C0) for every compiled circuit of one worktree with `openac_bench shape`.

Spartan sizes come from the product proving key when the worktree has one for that circuit.
"""
import argparse
import json
import os
import subprocess
import sys

import stage
import stagelib as sl


# The circuit source commit is the last commit under circom/circuits in the worktree (not the harness commit).
DEPTHS = {"main": (0, 0), "issuer": (8, 0), "revocation": (0, 10), "combined": (8, 10), "headline": (8, 20),
          "reg47": (8, 20), "gp47": (0, 0), "excl": (8, 20), "excl0": (0, 0)}
# Scenario configs write to shape-sc.jsonl. Their Show circuits are variants of a published one; the exclusion ones add D_excl.
VARIANT_OF = {"reg47": "headline", "gp47": "main", "excl": "headline", "excl0": "main"}
D_EXCL = {"excl": 20, "excl0": 20}
# The exclusion worktrees also compile the unchanged base Show, which keeps the base's parameters.
SHOW_BASE = {"excl": "headline", "excl0": "main"}


def show_params(config, name):
    """Template parameters of a Show circuit; None for any other circuit."""
    if name == "show":
        return sl.SHOW_PARAMS[SHOW_BASE.get(config, config)]
    return sl.SHOW_PARAMS[config] if name == "show_excl" else None


def pk_name(size, name):
    return f"{size}_{'show' if name.startswith('show') else 'prepare'}_proving.key"


def jobs(config, circom):
    """(circuit, r1cs path, key size or None) for each compiled circuit."""
    build = os.path.join(circom, "build")
    for name in ["jwt", "jwt_1k", "jwt_2k", "jwt_4k", "jwt_8k", "show", "show_excl", "ecdsa"]:
        r1cs = os.path.join(build, name, f"{name}.r1cs")
        if os.path.exists(r1cs):
            yield name, r1cs, (name.split("_")[1] if name.startswith("jwt_") else "2k" if name in ("show", "show_excl") else None)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--worktree", required=True)
    ap.add_argument("--config", required=True, choices=sorted(DEPTHS))
    ap.add_argument("--out", help="default: laptop/shape.jsonl, or laptop/shape-sc.jsonl for a scenario config")
    ap.add_argument("--only", nargs="*", help="circuit names to write (default: every compiled one)")
    a = ap.parse_args(argv)
    a.out = a.out or os.path.join(sl.laptop_root(), "shape-sc.jsonl" if a.config in VARIANT_OF else "shape.jsonl")
    eco = os.path.join(a.worktree, "wallet-unit-poc", "ecdsa-spartan2")
    binary = os.path.join(eco, "target", "release", sl.BIN_NAME)
    env = dict(os.environ)
    libs = stage.find_libdirs(binary)
    env["DYLD_FALLBACK_LIBRARY_PATH"] = ":".join(libs)
    commit = sl.sh(["git", "-C", a.worktree, "rev-parse", "--short", "HEAD"]).strip()
    d_iss, d_rev = DEPTHS[a.config]
    circuit_commit = sl.sh(["git", "-C", a.worktree, "log", "-1", "--format=%h", "--", "wallet-unit-poc/circom/circuits"]).strip()
    for name, r1cs, size in jobs(a.config, os.path.join(a.worktree, "wallet-unit-poc", "circom")):
        if a.only and name not in a.only:
            continue
        extra = {"config": "combined" if a.config == "headline" else a.config,
                 "variant_of": "headline" if a.config == "headline" else VARIANT_OF.get(a.config),
                 "matrix_id": "C0", "path": "product", "commit": circuit_commit, "harness_commit": commit, "spartan2_rev": sl.spartan2_rev(a.worktree),
                 "d_iss": d_iss, "d_rev": d_rev, "show_params": show_params(a.config, name),
                 "jwt_params": sl.JWT_PARAMS.get(name), "jwt_size": name.split("_")[1] if name.startswith("jwt_") else "1920" if name == "jwt" else None}
        if a.config in VARIANT_OF:
            extra["worktree_dirty"] = bool(sl.sh(["git", "-C", a.worktree, "status", "--porcelain"]).strip())
        if a.config in D_EXCL:
            extra["d_excl"] = D_EXCL[a.config]
        cmd = [binary, "shape", "--r1cs", r1cs, "--circuit", name, "--out", a.out, "--extra", json.dumps(extra)]
        pk = None if size is None else os.path.join(eco, "keys", pk_name(size, name))
        if pk and os.path.exists(pk):
            cmd += ["--pk", pk]
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        print(a.config, name, "rc", r.returncode, r.stderr[-200:], file=sys.stderr)


if __name__ == "__main__":
    main()
