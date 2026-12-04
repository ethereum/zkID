# Row schema for openacplus-bench

Every producer writes JSONL with one object per line:
- the Mac (`openac_bench` plus its drivers)
- the sweep scripts in `circom/scripts/benchmarks` (`SHAPE`, `INPUT`)
- the registry bench and the E2E workloads (Node)
- the phones (issue-40 flow harness, not in this tree)

The phone format is the source of truth. It is schema 2 as written by `bench/issue-40-arms`. The Mac copies it and adds the fields marked (mac).

## Row kinds

`DEVICE`, written once per process:
- `platform` (`macos` | `android` | `ios`), `product_model`, `soc_model`, `cpu_count`, `mem_total_kb`, `rayon_default_threads`
- `run_id`, `bench_sha`, `base_sha`, `thermal_status`
- (mac): `config` (`main` | `issuer` | `revocation` | `combined`), `cell`, `jwt_size` (`1k` | `2k` | `4k` | `8k`), `d_iss`, `d_rev`, `issuers`, `revoked`, `iss_path_len`, `rev_path_len`, `visit`, `pass`, `r1cs_present`, `spartan2_rev`, `keys_sha256` (map of file to sha256), `r1cs_sha256`, `power` (`ac` | `battery`), `therm` (the `pmset -g therm` speed limit)
- Phones add `config` and `cell` through `bench_inputs.*.json` (the run_id prefix `openacplus/`).

`SIZES`: file name to bytes for the keys used.

`ITER`, one per measured step per iteration:
- `step` is one of:
  - `prepare_witness`, `prepare_prove`, `prepare_reblind`, `prepare_total`
  - `show_prove`, `show_reblind`, `present_total`
  - `verify`, `verify_total`, `vk_load`, `key_load_prepare`, `key_load_show`, `load_keys_total`
- `wall_us`, `phase` (`cold` | `warm`), `iter`, `threads`, `ok` (proof verified and linked)
- `flow`: `proof_bytes`, `instance_bytes`, `prove_ms`, `witness_ms`, `proof_fingerprint`
- Mac rows may omit the Android-only probes: `freq_khz`, `cpu0`, `cpu1`, `peak_kb` and `peak_is_step`.

`DONE`: end of process, with `errors`.

## Mac-only kinds

`PEAKMEM`, one per `/usr/bin/time -l` process:
- `config`, `cell`, `phase` (`prepare` | `present` | `verify` | `online`), `run`
- `max_rss_bytes`, `peak_footprint_bytes`, `wall_s`

`CONTROL`, before each visit:
- `power`, `low_power_mode`, `therm`, `load_avg_1m`, `idle_gate_pass`, `ts`
- `attempt` (1 for the first try, higher for a crash retry), `cpu_limit` (the idle gate's total-CPU cap in percent) and `gap` (seconds between visits). The retry rows of a visit repeat `cpu_limit` and `gap`.

## Additional fields and steps

Fields on `DEVICE`, also copied onto `SHAPE` rows:
- `config`: adds `v1` (v1.0.0) and `variant` (generic-path sweep cell). The others stay `main`, `issuer`, `revocation`, `combined`.
- `matrix_id`: `C0` | `A1` | `A2` | `S-N` | `S-D` | `S-P` | `S-MT` | `S-B` | `X2` | `W` | `SC` | `BR`.
- `path`: `product` (the `flow.rs` calls on a ref) | `generic` (r1cs + wtns + layout file).
- `show_params`: the full Show template params as built, for example `[2,2,8,64,8,20]`. `null` for v1.0.0, whose Show is `Show(128)`.
- `jwt_params`: the JWT template params, for example `[2048,2000,4,50,128]`.
- `n_claims`, `m_pred`, `t_tok`, `beta`: unpacked from `show_params`.
- `population`: `{ "issuers": int, "revoked": int }`, the actual registry sizes behind the input.
- `workload`: `w1` | `w2` | `w3` | `eq_true` | `eq_false` | `le_true` | `le_false` | `ge_true` | `ge_false` | `prepare`, or `null`. The `eq_*`, `le_*` and `ge_*` workloads are the single-predicate request types of the W matrix (`*_false` expects a rejected statement); `w2` is the four-comparison policy.
- `input_sha256`: the sha256 of the frozen input JSON or `.wtns`.
- `batch`: B, for S-B rows.

New row kinds:

`SHAPE`, one per compiled circuit:
- `circuit`, `config`, the fields above, and `variant_of` (`headline` or null)
- `jwt_size` is `1920` for the default `jwt` circuit
- `constraints`, `wires`, `public_inputs`, `private_inputs`, `outputs`, `labels`
- `unpadded_constraints`: Spartan `sizes()`, or `null` when there is no key
- `nnz_a`, `nnz_b`, `nnz_c`
- `padded_constraints`, `padded_vars`, `num_shared`, `num_precommitted`, `num_rest`: Spartan `sizes()`, or `null` when there is no key
- `r1cs_sha256`

`REGISTRY`, one per timed registry operation (Node):
- `registry`: `issuer` | `revocation`
- `op`: `build` | `insert` | `insert_many` | `remove` | `revoke` | `revoke_many` | `unrevoke` | `update` | `sync` | `lookup` | `witness_member` | `witness_nonmember` | `path_verify` | `root_recompute` | `to_commitment` | `leaf_slots` | `refresh_incremental` | `refresh_rebuild` | `export` | `import` | `bandwidth`
- `population`, `k` (number of updates, for refresh), `wall_us`, `iter`, `phase`
- `bytes` (snapshot, index or delta size, where relevant), `heap_used_bytes`, `node_version`, `pkg_versions`

`E2E`, one per composed registry-update workload (`registry_update` or `stale_root_retry`), from `e2e-registry.ts`:
- `workload`, `stages` (each `name`, `wall_us`, `where` (`mac` | `phone` | `node`), `attempt`), `total_us` (the stage sum), `composed: true`
- `iter`, `k` (updates applied), `revoked`, `population`, `d_iss`, `d_rev`, `stub`, `bench_bin`, `platform`, `product_model`, `commit`, `spartan2_rev`, `node_version`, `smoke`
- `detail`: `attempt1` and `attempt2`, each with the overlapping timings kept out of the sum (`show_prove_ms`, `vk_load_ms`, `vk_digest_ms`), and `vk_in_verify`, true when a presentation reported only `verify_total`, so its `verify_total` stage includes the VK load

`CRASH`, one per failed visit attempt:
- `cell`, `attempt`, `signal` or `exit_code`, `stderr_tail`, `ts`

## Producer rules

1. **Provenance on every producer row.** Every `DEVICE`, `SHAPE` and `REGISTRY` row carries:
   - `command`: the exact command line that produced it
   - `commit`: the repo SHA of the tree that was built
   - `spartan2_rev`: the locked Spartan2 commit
2. **Depths are explicit.** Producers write `d_iss` and `d_rev` on `DEVICE` and `SHAPE` rows, with 0 when the tree is absent. Deriving them from `show_params` is a fallback for legacy rows only. `show_params` order is `[N, M, T, beta, (D_iss), (D_rev)]`:
   - main: 4 params
   - issuer: 5, the 5th is D_iss
   - revocation: 5, the 5th is D_rev
   - combined: 6
3. **`SHAPE` counts.**
   - `constraints`, `wires`, `public_inputs`, `private_inputs`, `outputs`, `labels` are the r1cs header values.
   - `loaded_constraints` and `loaded_wires` come from `circom_scotia::load_r1cs`.
   - `constraints` equals `loaded_constraints`. A header-only row has no `loaded_*`.
4. **Standalone SHA-256 gadget.** A `SHAPE` row with `circuit: "sha256"`, `matrix_id: "X2"`, and `compressions: 1`.
5. **New `ITER` step names:**
   - `statement_check`: public-value, root and policy acceptance, timed outside `verify`
   - `state_load`: loading the prepared state
   - `batch_reblind`: B reblinds of one prepared instance
   For `S-B`, `wall_us` of `batch_reblind` is the whole batch, and `DEVICE.batch` = B. Per tuple = `wall_us / B`. Bytes per tuple = `SIZES.batch_bytes / B`.
6. **Expected roots** for the statement check come from the registry: the `*.roots.json` next to each input. They do not come from the circuit's own evaluation. Configs without registries (v1, main) take their expected nonce and policy from the frozen input.
7. **Hash count, paper circuits (f17fffe, 1deb778).** The measured number of SHA-256 compressions is `2·D_iss + 2 + 2·D_rev + 3`. The paper's prediction, read as 2 compressions per hash, is `2(D_iss + D_rev + 3)`. The one-compression gap is `sha256(secret)`, which fits in a single block. Measured minus predicted is one.
8. **`REGISTRY` bandwidth rows.** `op: "bandwidth"` rows carry a `method` (rule 18), `phase: "model"` and `wall_us: null`.

## Overrides

Items 9 onward override the numbered items above wherever they conflict.

9. **One name per config.** The (8,20) headline is `config: "combined"` with `d_iss: 8, d_rev: 20`; "headline" appears only in cell ids. `config` takes exactly one of `v1|main|issuer|revocation|combined|variant`, or a scenario config (`reg47|gp47|excl|excl0`) on SC cells and their shape rows, with `variant_of` naming the published config. Mobile DEVICE rows must carry `config`; it is never defaulted.
10. **Verify definition, on every platform.**
    - `verify` is proof verification plus linkage only, with the VKs already in memory. It is the cross-platform comparable step.
    - `vk_load` reads VKs from storage. The row carries `vk_loaded` (for example `["prepare","show"]`). Platforms are compared on `vk_load` only for the first or cold iteration with both VKs loaded.
    - `vk_digest` is the Mac-only step that forces the VK digest. Spartan2 computes it on first use. The phones restore it from the verifying-key sidecar inside `vk_load`, and their DEVICE row says `vk_digest: "sidecar"`.
    - `statement_check` is separate.
    - "Verify + acceptance" = `verify` + `statement_check`, summed per iteration.
    - `verify_total` is kept for compatibility, but no table uses it.
11. **Show timing on the product and generic paths.**
    - Product path:
      - `show_witness` is the Show witness generation.
      - `show_prove_only` is the prove without the witness.
      - `show_prove` = `show_witness` + `show_prove_only`, which matches the phone's `show_prove`.
    - Generic path (precomputed `.wtns`):
      - `show_prove` is the prove only. It is comparable to product `show_prove_only`, not to product `show_prove`.
      - The totals are `show_total` or `prepare_total`. The generic path never emits `present_total`.
    - Every row has `path`. A sweep series never mixes paths.
12. **`ok` on every ITER row, on every platform.**
    - A verify row's `ok` is the verify verdict.
    - present, prepare and statement rows take `ok` from the verdict of the proof they produced, checked outside the timer.
    - An `ERROR` row with `(step, iter)` rejects that iteration.
    - `DONE.errors > 0` fails the cell.
13. **Smoke separation.**
    - Smoke rows carry `smoke: true` and live under a `smoke/` path segment (`laptop/smoke/`, `mobile/smoke/`, `registry/*smoke*`).
    - Rows under a `smoke` path segment are not measurements.
14. **Mac loads.**
    - Mac DEVICE rows carry `page_cache: "warm"`.
    - Mac key, state and VK loads have `phase: "first"`, not `cold`.
    - Phones keep `cold`, because they bypass the cache.
15. **Thermal state.**
    - Mac CONTROL and DEVICE rows carry `thermal_pressure`, from `com.apple.system.thermalpressurelevel` (0 = nominal).
    - Phone ITER rows carry `thermal_status` and `thermal_status_before`.
16. **Provenance.**
    - Generic cells carry `circuit_commit`, the commit the r1cs, wtns and keys came from, alongside the harness `commit`.
    - INPUT and SHAPE rows carry `commit`, the source tree of the circuits. circuit rows say the last commit that touched `circom/circuits` in their worktree.
    - `spartan2_rev` is the locked rev, or `"n/a:<reason>"`.
    - PEAKMEM rows carry `commit`, `binary_sha256`, `command`, `config`, `d_iss`, `d_rev` and `threads`.
    - The rows of one cell share one `commit`, `r1cs_sha256` and `keys_sha256`.
17. **Chain cells** (issuer, revocation, combined (8,10)) carry their actual `population` and `roots_source: "circuit"`. Cells staged against a registry roots file say `roots_source: "registry"`.
18. **`REGISTRY` op names.**
    - `path_verify` times a wallet-side path re-hash.
    - `root_recompute` is a full root recomputation.
    - Bandwidth `method` is `mirror_upper` (changed records), `mirror_min` (k·32 + 32 B) or `proof_fetch`.
    - `bytes` is the total for that k; `bytes_per_update` = `bytes / k`.
    - Proof-fetch bytes are computed at the labelled population and depth.
19. **`PHONECHECK` rows** (written after `verify_device_proofs.sh` and the root comparison): `device`, `config`, `session`, `proofs_valid`, `linked`, `roots_match_registry`, `command`.
20. **Fixture tags** (`bench_host` and phone rows): `fixture` holds the fixture name (for example `over18`), and `fixture_expect` is `"accept"` or `"reject"`. Measured BR and phone cells use only `fixture_expect: "accept"`. Rows whose `fixture_expect` is `"reject"` are not measurements. A row without `fixture_expect` counts as accept only when `fixture` is absent.

`SIZES` additions:
- `prepared_state_bytes`, split into `instance`, `witness` and `blinds`
- `presentation_bytes`: everything the verifier receives, meaning both proofs, the commitments and the public values
- `footprint_bytes`: what the wallet stores per credential (keys, witness-gen artifacts, prepared state)

## Files

| Path under `$OPENACPLUS_BENCH_ROOT/` | Contents |
|---|---|
| `laptop/runs/<run_id>/bench.jsonl` | `DEVICE`/`SIZES`/`ITER`/`DONE`/`CONTROL` |
| `laptop/shape.jsonl` | `SHAPE` |
| `laptop/shape-sc.jsonl` | `SHAPE` rows of the scenario configs |
| `variants/*.jsonl` | `SHAPE` and `INPUT` rows of the generic cells |
| `registry/registry.jsonl` | `REGISTRY` |
| `registry/registry-e2e.jsonl` | `REGISTRY` rows written by `e2e-registry.ts` |
| `e2e/e2e-k<k>-r<revoked>.jsonl` | `E2E`; one file holds one k and one population |
| `laptop/peakmem.jsonl` | `PEAKMEM` |
| `mobile/<phase>/openacplus/<run_id>/<device>/**/bench.jsonl` | phone rows, as pulled by `ddp_run.py` (the actual layout). A phone cell is identified by the `DEVICE` row's `config`, `cell` and `product_model`, not by path. |

## Registry rows

`circom/scripts/benchmarks/registry-bench.ts` writes the fields and ops below, calling the `@coordination-network/*` packages directly. Readers ignore fields they do not know.

New fields:
- `calls`: 1, or 1000 for micro-ops. `wall_us` is per call and a float.
- `ok`: true on rows whose result was verified.
- `entries_before`, `entries_after`: on mutating ops.
- `depth_after`: on issuer mutating ops.
- `beyond_circuit`: on issuer rows; true when the population is over 256, the most the built circuit holds.

New ops:
- `lookup`, with `method` `hit` or `miss`.
- `to_commitment`; issuer rows carry `method: "in_generate_proof"`.
- `leaf_slots` (revocation).
- `sync`, `unrevoke`, `update`.
- `insert_many`, with k = 1 or 100.
- `revoke_many`, with k = 1, 100 or 1000.
- `bandwidth` with `method: "full_sync"`; `wall_us` and `k` are null.

Op semantics:
- `insert` takes a registry from population − 1 to population.
- `remove` removes from a fresh full tree.
- Witnesses and `path_verify` time 1000 calls per region.
- Mutating ops start each iteration from a fresh `import(snapshot, false)`.
