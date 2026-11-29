import assert from "assert";
import { jobs, limbsToBigInt } from "../../scripts/benchmarks/build-inputs.ts";
import { buildRevocationWitness, computeRevocationCommitment, createRevocationRegistry, toLimbs } from "../../src/revocation.ts";
import { buildSeededRevocationRegistry, seededCommitments } from "../../src/seeded-registries.ts";

describe("build-inputs jobs", () => {
  const sd = jobs("timed").filter((j) => j.matrix === "S-D");

  it("gives every S-D input one population that fits depth 8", () => {
    assert.ok(sd.length >= 9);
    for (const j of sd) {
      assert.strictEqual(j.issuers, 256);
      assert.strictEqual(j.revoked, 128);
    }
  });

  it("includes the (8,20) reference circuit in the S-D series", () => {
    assert.ok(sd.some((j) => j.cell === "sn_show_n2"));
  });

  it("keeps S-P populations separate", () => {
    const sp = jobs("population").map((j) => j.revoked);
    assert.deepStrictEqual(sp.sort((a, b) => a - b), [1024, 32768]);
  });
});

describe("build-inputs revocation witness", () => {
  const issuer = { x: 11n, y: 22n };
  const value = (3n << 200n) + 12345n;
  const baseValue = toLimbs(value).map(String);

  it("reads the base revocationValue limbs back to the signed value", () => {
    assert.strictEqual(limbsToBigInt(baseValue), value);
  });

  it("builds a witness whose registry root matches the seeded registry", () => {
    const reg = buildSeededRevocationRegistry(128, 1);
    const w = buildRevocationWitness(issuer, limbsToBigInt(baseValue), reg, 8);
    assert.deepStrictEqual(w.revocationValue, toLimbs(value));
    assert.strictEqual(w.revocationSiblings.length, 8);
    assert.strictEqual(w.revocationDepth, BigInt(reg.depth));
    assert.strictEqual(reg.root, buildSeededRevocationRegistry(128, 1).root);
  });

  it("rejects a value whose commitment is already in the registry", () => {
    const reg = createRevocationRegistry([...seededCommitments("rev", 1, 8), computeRevocationCommitment(issuer, value)]);
    assert.throws(() => buildRevocationWitness(issuer, limbsToBigInt(baseValue), reg, 8), /revoked/);
  });

  it("binds the commitment to the issuer key", () => {
    const reg = createRevocationRegistry([...seededCommitments("rev", 1, 8), computeRevocationCommitment(issuer, value)]);
    assert.doesNotThrow(() => buildRevocationWitness({ x: 11n, y: 23n }, value, reg, 8));
  });
});
