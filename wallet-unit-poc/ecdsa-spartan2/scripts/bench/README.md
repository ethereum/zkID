# OpenAC+ benchmarks

Scripts that measure the OpenAC+ prototype and write the raw rows.
The row formats are in [SCHEMA.md](SCHEMA.md).

## What is measured

- **Mac, per config:** Prepare and Show proving, verify, key and witness sizes, circuit shapes, peak memory. Binary: `openac_bench`.
- **Registries (Node):** issuer and revocation tree operations, snapshots, bandwidth. Run from the `registry-server` worktree (step 5).
- **Phones:** the same Prepare, Show and verify steps on an iPhone and an Android phone.

Raw rows and generated output go to `$OPENACPLUS_BENCH_ROOT`, never into git.

## Circuits measured

`combined` and `headline` build the circuits at ee755ae, where revocation is bound to the issuer key. They do not reproduce the paper's (8,10) and (8,20) numbers: the paper measured f17fffe for (8,10) and 1deb778 for (8,20).
To reproduce the paper, add detached worktrees at c898b62 (combined) and b27f233 (headline), and follow the README in that combined checkout. `issuer` and `revocation` still build their older circuits.
After pulling, recompile, rerun key setup and restage.

## Prerequisites

- Rust (the toolchain the repo builds with).
- Node with yarn 4 (`packageManager` in `circom/package.json`).
- `circom`, on the `PATH`.
- Python 3.11 or newer (`tomllib`).
- `/usr/bin/time` (macOS), used for peak memory.

## Worktrees and paths

One git worktree per config. `combined` is the branch you clone; the others are added next to it. `headline` is `combined` plus the D_rev 20 change only.

```
export OPENACPLUS_WORKTREES=<dir that will hold the worktrees>
export OPENACPLUS_BENCH_ROOT=<dir outside any git tree; it may start empty>
mkdir -p "$OPENACPLUS_WORKTREES"

git worktree add "$OPENACPLUS_WORKTREES/combined"   bench/openacplus/combined
git worktree add "$OPENACPLUS_WORKTREES/headline"   bench/openacplus/headline
git worktree add "$OPENACPLUS_WORKTREES/main"       bench/openacplus/main
git worktree add "$OPENACPLUS_WORKTREES/issuer"     bench/openacplus/issuer
git worktree add "$OPENACPLUS_WORKTREES/revocation" bench/openacplus/revocation
git worktree add "$OPENACPLUS_WORKTREES/v1"         bench/openacplus/v1   # based on tag v1.0.0
git worktree add "$OPENACPLUS_WORKTREES/registry-server" bench/openacplus/registry-server   # PR #129, only for step 5
```

The drivers look a config up as `$OPENACPLUS_WORKTREES/<config>`; the `variant` cells are built from `combined`. They exit with a message if either variable is unset or the root sits inside a git work tree. Keep every worktree clean while measuring.

Where each command runs:

| Command | Directory |
|---|---|
| Python drivers (`stage*.py`, `run_matrix.py`, `peakmem.py`, `shape_all.py`) | `$OPENACPLUS_WORKTREES/combined/wallet-unit-poc/ecdsa-spartan2/scripts/bench` |
| `yarn`, `npx tsx` (variants, inputs) | `<worktree>/wallet-unit-poc/circom` |
| `yarn`, `npx tsx` (registry bench) | `$OPENACPLUS_WORKTREES/registry-server/wallet-unit-poc/circom` |
| `cargo build` | `<worktree>/wallet-unit-poc/ecdsa-spartan2` |

## Build

In every worktree (`v1 main issuer revocation combined headline`), install, compile the circuits and build the binary:

```
for c in v1 main issuer revocation combined headline; do
  W="$OPENACPLUS_WORKTREES/$c/wallet-unit-poc"
  (cd "$W/circom" && yarn install --immutable && yarn compile:all)
  (cd "$W/ecdsa-spartan2" && cargo build --release --bin openac_bench)
done
```

`yarn compile:all` takes a long time. Do not run `target/release/openac_bench` directly: it fails with a dylib rpath error. Staging copies the binary together with its dylibs, and every measurement uses that staged copy.

**Inputs.** Use the tracked `wallet-unit-poc/circom/inputs/{jwt,show}/<size>/default.json` as they are. Never run `yarn generate:inputs` in a measurement worktree, because it rewrites those tracked files. To undo it, run `git checkout -- wallet-unit-poc/circom/inputs`. Only the headline's seeded inputs are generated, and they are written outside git (next section).

**Keys.** Staging copies keys from `<worktree>/wallet-unit-poc/ecdsa-spartan2/keys/<size>_*.key`, so set them up first. `keys/` is in `ecdsa-spartan2/.gitignore`. The package has two binaries, so `--bin ecdsa-spartan2` is required. These are the sizes each config stages:

| Config | Sizes |
|---|---|
| `combined` | 1k, 2k, 4k, 8k |
| `v1`, `main`, `issuer`, `revocation`, `headline` | 1k, 2k |

On branches that include PR #115 (`main`), setup also writes `*_verifying.digest` sidecars, staging copies them, and the `vk_digest` step is then near zero.

From each worktree's `wallet-unit-poc/ecdsa-spartan2`, for every size `<S>` in its row:
```
cargo run --release --bin ecdsa-spartan2 -- show setup --size <S> --input ../circom/inputs/show/<S>/default.json
cargo run --release --bin ecdsa-spartan2 -- prepare setup --size <S> --input ../circom/inputs/jwt/<S>/default.json
```
The `headline` Show keys use the headline worktree's inputs.
```
cargo run --release --bin ecdsa-spartan2 -- show setup --size 1k --input "$OPENACPLUS_BENCH_ROOT/laptop/inputs/headline/show-1k.json"
cargo run --release --bin ecdsa-spartan2 -- show setup --size 2k --input "$OPENACPLUS_BENCH_ROOT/variants/headline/show-2k.json"
```
Make those two files first (next paragraph). The headline Prepare setup uses the tracked default JWT input like the other configs.

**Headline and variant inputs.** Once, from `combined/wallet-unit-poc/circom` (the first two lines from the `headline` worktree, since they read that tree's compiled JWT wasm). The population matches the registry bench (256 issuers, 1,046,528 revoked).

```
npx tsx src/generate-inputs.ts --size 2k --issuers 256 --revoked 1046528 --seed 1 --out "$OPENACPLUS_BENCH_ROOT/variants/headline/show-2k.json"
npx tsx src/generate-inputs.ts --size 1k --issuers 256 --revoked 1046528 --seed 1 --out "$OPENACPLUS_BENCH_ROOT/laptop/inputs/headline/show-1k.json"
mkdir -p build/_bench && ln -sfn "$OPENACPLUS_WORKTREES/headline/wallet-unit-poc/circom/build/show" build/_bench/headline   # run-sweep reuses the headline Show build
npx tsx scripts/benchmarks/run-sweep.ts            # compiles the sweep cells, writes variants/shape.jsonl
npx tsx scripts/benchmarks/run-sweep.ts --sym-only  # adds the .sym files that staging reads
npx tsx scripts/benchmarks/build-inputs.ts         # Show inputs and witnesses, variants/inputs.jsonl
npx tsx scripts/benchmarks/build-jwt-inputs.ts     # the N = 8 and 16 Prepare inputs
```

Each `--out X.json` also writes `X.jwt.json` and `X.roots.json`, the three files staging reads. `run-sweep.ts --list` and `build-inputs.ts --list` show the cells.

## Run

**1. Shapes and staging.** Staging copies each cell's binary, dylibs, keys, inputs and meta under `$OPENACPLUS_BENCH_ROOT/laptop/stage/`.
```
for c in v1 main issuer revocation combined headline; do
  python3 shape_all.py --worktree "$OPENACPLUS_WORKTREES/$c" --config $c
done
python3 stage_all.py
python3 stage_generic_all.py
```
`stage_all.py` takes the groups `chain` and `headline`, and `--only CELL [CELL ...]` to stage single cells; `--only` needs a group, for example `python3 stage_all.py chain --only A1-combined-2k`. `stage_generic_all.py` also takes `--only CELL ...`. A selected cell needs only its own worktree.

**2. Smoke run.** One short visit, written under `laptop/smoke/` and marked `smoke: true`. Check it before spending hours.
```
python3 run_matrix.py --smoke --no-gate --run-id smoke-$(date +%Y%m%d) --warm 1 --visits 1 matrices/A1.json --only A1-combined-2k
python3 run_matrix.py --dry-run --run-id w1 matrices/A1.json matrices/A2.json   # visit order and time estimate
```
Matrix files go before `--only`, because `--only` takes many cell ids. The smoke passes when every proving or verifying `ITER` row has `ok: true` and the `DONE` row shows `errors: 0`. Key-load rows (`key_load_prepare`, `key_load_show`, `load_keys_total`) carry no `ok`.

**3. Window 1** (about 1.3 h) and **window 2** (about 2.4 h). Rows go to `laptop/runs/<run-id>/`.
```
python3 run_matrix.py --run-id w1-$(date +%Y%m%d) matrices/A1.json matrices/A2.json
python3 run_matrix.py --run-id w2-$(date +%Y%m%d) matrices/S-B.json matrices/S-D.json matrices/S-MT.json \
  matrices/S-N.json matrices/S-P.json matrices/X2.json
```
Check window 1 before window 2: no `"ok":false` rows, and every `DONE` row has `"errors":0`. The binary writes compact JSON, so a plain grep finds both.

**4. Peak memory.** `run_matrix.py` does not run these cells. `--config` is the stage directory name.
```
python3 peakmem.py --config main --cell A1-main-2k --runs 3
python3 peakmem.py --config headline --cell A1-headline-2k --runs 3
```

**5. Registry runs.** From the `registry-server` worktree (PR #129), where the registry bench lives. Install once in its `wallet-unit-poc/circom`: `yarn install --immutable`. The bench takes one population per process (`--pops`). Its defaults are revocation 1024, 32768 and 1,046,528, and issuer 256 and 65,536 (the larger one is beyond the built circuit). Add `--smoke` for a quick check.
```
export NODE_OPTIONS="--expose-gc --max-old-space-size=16384"
for p in 256 65536 1024 32768 1046528; do npx tsx scripts/benchmarks/registry-bench.ts --pops $p; done
```
The bench writes `$OPENACPLUS_BENCH_ROOT/registry/registry.jsonl`.

**6. Reading the rows.** A timing is the median [p25, p75] of `wall_us` over the warm `ITER` rows of one cell and step, pooled over all visits (A1 gives 30 values). Quartiles use linear interpolation.
Leave out `ok:false` rows, smoke rows, any iteration named by an `ERROR` row, and visits whose `DEVICE` row has `gate: "failed"`. Phones also drop the first two warm iterations of each session.
Sums are taken per iteration, before the median:
- offline: `prepare_witness` + `prepare_prove`
- online, tuple ready: `show_prove` + `show_reblind`
- import: offline + `prepare_reblind`
- warm: `present_total` + `verify` + `statement_check`
- cold: iteration 0's key loads, `vk_load` and `vk_digest` (Mac), plus the warm steps

Peak memory is the largest per-phase median of `max_rss_bytes`. Registry numbers are the median over the 5 warm rows per (registry, op, method, population, k). Per-level costs and the cost model are least-squares fits over the `SHAPE` counts.

Tests: `python3 -m unittest discover tests` from this directory, and `NODE_OPTIONS=--max-old-space-size=16384 yarn tsx ./node_modules/mocha/bin/mocha.js --no-config --extension ts --timeout 900000 "tests/bench/*.test.ts"` from `circom`.

## Quiet-machine rules

- AC power, lid open, no Xcode, Android Studio or browsers.
- Nothing else compiling or testing. Check with `ps -Ao %cpu,command -r | head`.
- `run_matrix.py` runs an idle gate before every visit: no `cargo`, `rustc` or emulator running, no `gradle`, `flutter` or `circom` above 5% CPU, total CPU under 100%, nominal thermal pressure. A gate that does not clear within its timeout fails the visit. Do not use `--no-gate` outside smoke runs.
- Run Node producers from clean trees with `--expose-gc`.
- A visit that overlaps other work is untrusted. Move that run aside and redo it.

## Phones

- Access to the Developer Device Platform (DDP) is needed. Each submit costs device time, so ask before submitting.
- The mobile app and `bench_host` come from the PR #115 mobile tree. It is not part of these branches.
- Protocol: 12 warm iterations with a 3 s cooldown. This keeps the test run under the DDP iPhone limit of about 5 minutes; a whole session, setup included, takes about 6 minutes.
- After each session, check the proofs and the roots, then record a `PHONECHECK` row.
- For an iOS-versus-Android comparison, use a pair of phones matched on Geekbench score and RAM.

## Never commit

Do not commit r1cs files, keys, witnesses, staged binaries, inputs or result rows. They are large, and the keys and inputs are generated locally. Keep them under `$OPENACPLUS_BENCH_ROOT`.
