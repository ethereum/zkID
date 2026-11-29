import assert from "assert";
import { execFileSync } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { sha256 } from "@noble/hashes/sha2";
import { buildSeededIssuerRegistry, buildSeededRevocationRegistry } from "../../src/seeded-registries.ts";
import { issuerCommitment } from "../../src/issuer-hiding.ts";
import { buildRevocationWitness, bytesToBigInt } from "../../src/revocation.ts";

const circom = path.resolve(__dirname, "..", "..");
const tsx = path.join(circom, "node_modules", ".bin", "tsx");
const jwtWasm = path.join(circom, "build", "jwt_1k", "jwt_1k_js", "jwt_1k.wasm");
const REVOKED = 5;
const ISSUERS = 16;

const limbs = (l: string[]) => (BigInt(l[0]) << 128n) | BigInt(l[1]);
const holderValue = (seed: number) => bytesToBigInt(sha256(new TextEncoder().encode(`holder|${seed}`)));
const json = (v: unknown) => JSON.parse(JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x)));

describe("generate-inputs seeded mode", function () {
  this.timeout(120000);
  let dir: string;
  const run = (seed: number, tag: string) => {
    const out = path.join(dir, `${tag}.json`);
    execFileSync(
      tsx,
      ["src/generate-inputs.ts", "--size", "1k", "--issuers", String(ISSUERS), "--revoked", String(REVOKED), "--seed", String(seed), "--out", out],
      { cwd: circom, stdio: "pipe" },
    );
    return {
      show: JSON.parse(fs.readFileSync(out, "utf8")),
      roots: JSON.parse(fs.readFileSync(out.replace(/\.json$/, ".roots.json"), "utf8")),
    };
  };
  let a: ReturnType<typeof run>, again: ReturnType<typeof run>, b: ReturnType<typeof run>;

  // The run needs the compiled 1k JWT wasm to read claim identities; without it the suite skips.
  before(function () {
    if (!fs.existsSync(jwtWasm)) this.skip();
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "geninputs-"));
    a = run(3, "a");
    again = run(3, "again");
    b = run(4, "b");
  });
  after(() => dir && fs.rmSync(dir, { recursive: true, force: true }));

  it("uses sha256('holder|<seed>') as the revocation value", () => {
    assert.strictEqual(limbs(a.show.revocationValue), holderValue(3));
    assert.strictEqual(limbs(b.show.revocationValue), holderValue(4));
  });

  it("is deterministic per seed in value and roots", () => {
    assert.deepStrictEqual(again.show.revocationValue, a.show.revocationValue);
    assert.strictEqual(again.roots.revocationRoot, a.roots.revocationRoot);
    assert.notDeepStrictEqual(b.show.revocationValue, a.show.revocationValue);
    assert.notStrictEqual(b.roots.revocationRoot, a.roots.revocationRoot);
  });

  it("emits a non-membership witness against the seeded revocation registry", () => {
    const reg = buildSeededRevocationRegistry(REVOKED, 3);
    assert.strictEqual(a.roots.revocationRoot, reg.root.toString());
    const issuer = { x: BigInt(a.show.issuerKeyX), y: BigInt(a.show.issuerKeyY) };
    // The padded depth is read from the input, so the test holds at any configured D_rev.
    const expected = buildRevocationWitness(issuer, holderValue(3), reg, a.show.revocationSiblings.length);
    for (const [k, v] of Object.entries(expected)) assert.deepStrictEqual(a.show[k], json(v), k);
    assert.strictEqual(a.roots.revoked, REVOKED);
  });

  it("puts the issuer last in the seeded issuer registry", () => {
    const issuer = { x: BigInt(a.show.issuerKeyX), y: BigInt(a.show.issuerKeyY) };
    const reg = buildSeededIssuerRegistry(issuer, ISSUERS, 3);
    assert.strictEqual(a.roots.issuerRoot, reg.root.toString());
    assert.strictEqual(a.show.issuerTreeIndex, String(ISSUERS - 1));
    assert.strictEqual(reg.generateProof(issuerCommitment(issuer)).index, ISSUERS - 1);
  });
});
