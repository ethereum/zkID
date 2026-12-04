import assert from "assert";
import { execFileSync } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { acceptPresentation, assertSmokeOutput, assertOnlyRegistryFieldsChanged, composeRow, presentStages, stalePair, type Stage } from "../../scripts/benchmarks/e2e-registry.ts";

describe("e2e smoke output guard", () => {
  const root = "/bench";
  it("accepts paths under <root>/<dir>/smoke only", () => {
    assertSmokeOutput("/bench/e2e/smoke/x.jsonl", root, "e2e");
    assertSmokeOutput("/bench/registry/smoke/sub/y.jsonl", root, "registry");
    for (const bad of ["/bench/e2e/x.jsonl", "/bench/e2e/smoke/../x.jsonl", "/bench/registry/smoke/z.jsonl", "/tmp/x.jsonl", "/bench/e2e/smoke"]) {
      assert.throws(() => assertSmokeOutput(bad, root, "e2e"), /smoke output/, bad);
    }
  });
});

describe("e2e registry helpers", () => {
  it("accepts only a presentation whose roots equal the verifier's accepted roots", () => {
    const accepted = { issuerRoot: 5n, revocationRoot: 9n };
    assert.deepStrictEqual(acceptPresentation({ issuerRoot: 5n, revocationRoot: 9n }, accepted), { ok: true });
    assert.deepStrictEqual(acceptPresentation({ issuerRoot: 5n, revocationRoot: 8n }, accepted), { ok: false, reason: "revocationRoot" });
    assert.deepStrictEqual(acceptPresentation({ issuerRoot: 4n, revocationRoot: 9n }, accepted), { ok: false, reason: "issuerRoot" });
  });

  it("sums stage times into a composed row", () => {
    const stages: Stage[] = [
      { name: "a", wall_us: 10, where: "node" },
      { name: "b", wall_us: 32, where: "mac" },
    ];
    const row = composeRow("stale_root_retry", stages, true);
    assert.strictEqual(row.total_us, 42);
    assert.strictEqual(row.kind, "E2E");
    assert.strictEqual(row.composed, true);
  });

  it("allows only registry witness fields to differ from the staged input", () => {
    const staged = { nonce: "1", revocationDepth: "20", revocationSiblings: [["1", "2"]] };
    assertOnlyRegistryFieldsChanged(staged, { ...staged, revocationDepth: "21", revocationSiblings: [["3", "4"]] });
    assert.throws(() => assertOnlyRegistryFieldsChanged(staged, { ...staged, nonce: "2" }), /nonce/);
  });

  const res = (extra = {}) => ({ ok: true, statement_ok: true, present_total_ms: 1500, show_prove_ms: 700, verify_total_ms: 3200, statement_check_ms: 0.02, ...extra });

  it("keeps show_prove and vk_load out of the stages", () => {
    const p = presentStages(res({ verify_ms: 180, vk_load_ms: 3000, vk_digest_ms: 12 }), 1, "statement_check", 300);
    assert.deepStrictEqual(p.stages.map((s) => s.name), ["witness_inputs", "present_total", "verify", "statement_check"]);
    assert.strictEqual(p.detail.show_prove_ms, 700);
    assert.strictEqual(p.detail.vk_load_ms, 3000);
    assert.strictEqual(p.vkInVerify, false);
  });

  it("falls back to verify_total and flags the VK load inside it", () => {
    const p = presentStages(res(), 1, "statement_check", 300);
    assert.ok(p.stages.some((s) => s.name === "verify_total"));
    assert.strictEqual(p.vkInVerify, true);
  });

  it("builds stale_root_retry from both presentations and registry_update from the second only", () => {
    const first = presentStages(res({ verify_ms: 180 }), 1, "root_rejected", 300);
    const second = presentStages(res({ verify_ms: 180 }), 2, "statement_check", 300);
    const refresh: Stage = { name: "witness_refresh", wall_us: 25_000, where: "node" };
    const [update, stale] = stalePair(first, refresh, second, {});
    const sum = (xs: Stage[]) => xs.reduce((a, s) => a + s.wall_us, 0);
    assert.strictEqual(stale.workload, "stale_root_retry");
    assert.strictEqual(update.workload, "registry_update");
    assert.strictEqual(update.total_us, sum([refresh, ...second.stages]));
    assert.strictEqual(stale.total_us, sum([...first.stages, refresh, ...second.stages]));
    assert.ok(!update.stages.some((s) => s.name === "registry_update"));
    const keys = stale.stages.map((s) => `${s.name}#${s.attempt}`);
    assert.strictEqual(new Set(keys).size, keys.length);
  });
});

describe("e2e-registry with the stub prover", function () {
  this.timeout(120000);
  const circom = path.resolve(__dirname, "..", "..");
  const files = (dir: string): string[] =>
    fs.existsSync(dir) ? fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.join(e.parentPath, e.name)) : [];

  it("refuses an explicit --out outside the smoke directory for a stub run", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "e2e-root-"));
    const base = path.join(root, "base.json");
    fs.writeFileSync(base, JSON.stringify({
      issuerKeyX: "11", issuerKeyY: "22", revocationValue: ["0", "12345"], revocationSiblings: Array(20).fill(["0", "0"]),
    }));
    try {
      let stderr = "";
      try {
        execFileSync(path.join(circom, "node_modules", ".bin", "tsx"), [
          "scripts/benchmarks/e2e-registry.ts", "--bench-bin", path.join(circom, "tests", "bench", "stub-bench-bin.sh"),
          "--base", base, "--revoked", "50", "--k", "2", "--iters", "1", "--out", path.join(root, "e2e", "measured.jsonl"),
        ], { cwd: circom, env: { ...process.env, OPENACPLUS_BENCH_ROOT: root }, stdio: "pipe" });
        assert.fail("expected the run to be refused");
      } catch (e) {
        stderr = String((e as { stderr?: Buffer }).stderr ?? e);
      }
      assert.match(stderr, /smoke output .* must be under/);
      assert.deepStrictEqual(files(root).map((f) => path.relative(root, f)), ["base.json"]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("writes only under the smoke directories, with the registry rows in registry/smoke", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "e2e-root-"));
    const base = path.join(root, "base.json");
    fs.writeFileSync(base, JSON.stringify({
      issuerKeyX: "11", issuerKeyY: "22", revocationValue: ["0", "12345"], revocationSiblings: Array(20).fill(["0", "0"]),
    }));
    try {
      execFileSync(path.join(circom, "node_modules", ".bin", "tsx"), [
        "scripts/benchmarks/e2e-registry.ts", "--bench-bin", path.join(circom, "tests", "bench", "stub-bench-bin.sh"),
        "--base", base, "--revoked", "50", "--k", "2", "--iters", "1",
      ], { cwd: circom, env: { ...process.env, OPENACPLUS_BENCH_ROOT: root }, stdio: "pipe" });
      const rel = files(root).map((f) => path.relative(root, f)).filter((f) => f !== "base.json").sort();
      assert.deepStrictEqual(rel, ["e2e/smoke/e2e-k2-r50.jsonl", "registry/smoke/registry-e2e.jsonl"]);
      const rows = fs.readFileSync(path.join(root, "e2e/smoke/e2e-k2-r50.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      assert.deepStrictEqual(rows.map((r) => r.workload), ["registry_update", "stale_root_retry"]);
      assert.ok(rows.every((r) => r.smoke === true && r.stub === true));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
