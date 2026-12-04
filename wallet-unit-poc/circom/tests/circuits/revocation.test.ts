import type { WitnessTester } from "circomkit";
import assert from "assert";
import { createHash, randomBytes } from "crypto";
import { circomkit } from "../common/index.ts";
import { witnessValues } from "../common/witness-signals.ts";
import { bindPredicateName } from "../common/claim-identity.ts";
import { generateMockData } from "../../src/mock-vc-generator.ts";
import { generateShowCircuitParams, generateShowInputs, signDeviceNonce } from "../../src/show.ts";
import {
  buildRevocationWitness,
  bytesToBigInt,
  computeRevocationCommitment,
  createRevocationRegistry,
  generateRevocationValue,
  issuerKeyBits,
  toLimbs,
  type RevocationWitness,
} from "../../src/revocation.ts";
import { be32 } from "../../src/utils.ts";
import { DEFAULT_TEST_ISSUER, type IssuerKeyPoint } from "../../src/issuer-hiding.ts";
import { p256 } from "@noble/curves/nist.js";

const MAX_DEPTH = 4;

const ISSUER = DEFAULT_TEST_ISSUER;
const OTHER_ISSUER: IssuerKeyPoint = (() => {
  const { x, y } = p256.Point.BASE.multiply(2n).toAffine();
  return { x, y };
})();
const randomCommitments = (n: number) => Array.from({ length: n }, () => bytesToBigInt(randomBytes(32)));

function checkInputs(w: RevocationWitness, issuer: IssuerKeyPoint = ISSUER) {
  return {
    issuerKeyBits: issuerKeyBits(issuer),
    value: w.revocationValue,
    leafValue: w.revocationLeafValue,
    leafNextValue: w.revocationLeafNextValue,
    leafIndex: w.revocationLeafIndex,
    depth: w.revocationDepth,
    siblings: w.revocationSiblings,
  };
}

// Reuses the Merkle path of a leaf `commitment` is a member of.
function withLeafOf(w: RevocationWitness, registry: ReturnType<typeof createRevocationRegistry>, commitment: bigint) {
  const proof = registry.generateProof(commitment);
  const siblings = Array.from({ length: MAX_DEPTH }, (_, i) => toLimbs(proof.siblings[i] ?? 0n));
  return {
    ...checkInputs(w),
    leafValue: toLimbs(proof.leaf.value),
    leafNextValue: toLimbs(proof.leaf.nextValue),
    leafIndex: BigInt(proof.leafIndex),
    depth: BigInt(proof.siblings.length),
    siblings,
  };
}

const digest = (...words: bigint[]) =>
  BigInt("0x" + createHash("sha256").update(Buffer.concat(words.map((w) => Buffer.from(be32(w))))).digest("hex"));
const leafHash = (value: bigint, next: bigint) => digest(value, next, 1n);
const joinLimbs = ([hi, lo]: bigint[]) => (hi << 128n) | lo;

async function circuitRoot(circuit: WitnessTester<any, ["root"]>, inputs: Record<string, any>) {
  const w = await circuit.calculateWitness(inputs);
  await circuit.expectConstraintPass(w);
  return joinLimbs((await circuit.readWitnessSignals(w, ["root"])).root as bigint[]);
}

// Hashes `node` up through `siblings`, taking the side from the bits of `index`.
function walkUp(node: bigint, index: number, siblings: bigint[]) {
  return siblings.reduce((acc, sib, j) => ((index >> j) & 1 ? digest(sib, acc) : digest(acc, sib)), node);
}

// Digests of every tree level, level 0 being the leaf hashes. A lone last node moves up unchanged.
function treeLevels(registry: ReturnType<typeof createRevocationRegistry>) {
  const levels = [registry.leafSlots.map((l) => leafHash(l.value, l.nextValue))];
  while (levels[levels.length - 1]!.length > 1) {
    const below = levels[levels.length - 1]!;
    levels.push(
      Array.from({ length: Math.ceil(below.length / 2) }, (_, i) =>
        i * 2 + 1 < below.length ? digest(below[i * 2]!, below[i * 2 + 1]!) : below[i * 2]!,
      ),
    );
  }
  return levels;
}

describe("RevocationCommitment", () => {
  let circuit: WitnessTester<["issuerKeyBits", "value"], ["out"]>;

  before(async () => {
    circuit = await circomkit.WitnessTester("RevocationCommitment", {
      file: "components/revocation",
      template: "RevocationCommitment",
      recompile: true,
    });
  });

  it("matches sha256(be32(x) || be32(y) || be32(value) || be32(3))", async () => {
    const value = generateRevocationValue();
    await circuit.expectPass(
      { issuerKeyBits: issuerKeyBits(ISSUER), value: toLimbs(value) },
      { out: toLimbs(computeRevocationCommitment(ISSUER, value)) },
    );
  });

  it("gives different commitments for the same value under different issuers", () => {
    const value = generateRevocationValue();
    assert.notStrictEqual(computeRevocationCommitment(ISSUER, value), computeRevocationCommitment(OTHER_ISSUER, value));
  });

  it("rejects a limb above 128 bits", async () => {
    await circuit.expectFail({ issuerKeyBits: issuerKeyBits(ISSUER), value: [1n << 128n, 0n] });
  });
});

describe("RevocationCheck", () => {
  let circuit: WitnessTester<any, ["root"]>;

  before(async () => {
    circuit = await circomkit.WitnessTester("RevocationCheck", {
      file: "components/revocation",
      template: "RevocationCheck",
      params: [MAX_DEPTH],
      recompile: true,
    });
  });

  it("proves an unrevoked credential and outputs the registry root", async () => {
    const registry = createRevocationRegistry(randomCommitments(7));
    const witness = buildRevocationWitness(ISSUER, generateRevocationValue(), registry, MAX_DEPTH);

    await circuit.expectPass(checkInputs(witness), { root: toLimbs(registry.root) });
  });

  it("outputs the sentinel leaf hash for an empty registry", async () => {
    const registry = createRevocationRegistry();
    const witness = buildRevocationWitness(ISSUER, generateRevocationValue(), registry, MAX_DEPTH);

    await circuit.expectPass(checkInputs(witness), { root: toLimbs(registry.root) });
  });

  it("rejects a revoked commitment", async () => {
    const value = generateRevocationValue();
    const commitment = computeRevocationCommitment(ISSUER, value);
    const registry = createRevocationRegistry([...randomCommitments(3), commitment]);
    const witness = buildRevocationWitness(ISSUER, value, createRevocationRegistry(), MAX_DEPTH);

    await circuit.expectFail(withLeafOf(witness, registry, commitment));
  });

  it("does not revoke the same value under another issuer", async () => {
    const value = generateRevocationValue();
    const registry = createRevocationRegistry([...randomCommitments(3), computeRevocationCommitment(OTHER_ISSUER, value)]);
    const witness = buildRevocationWitness(ISSUER, value, registry, MAX_DEPTH);

    await circuit.expectPass(checkInputs(witness), { root: toLimbs(registry.root) });
    assert.throws(() => buildRevocationWitness(OTHER_ISSUER, value, registry, MAX_DEPTH), /revoked/);
  });

  it("rejects a witness built for another issuer's commitment", async () => {
    const value = generateRevocationValue();
    const commitment = computeRevocationCommitment(ISSUER, value);
    const registry = createRevocationRegistry([...randomCommitments(3), commitment]);
    // A non-membership path for (OTHER_ISSUER, value) does not cover (ISSUER, value).
    const witness = buildRevocationWitness(OTHER_ISSUER, value, registry, MAX_DEPTH);

    await circuit.expectFail(checkInputs(witness, ISSUER));
  });

  it("does not accept an internal node as a low leaf", async () => {
    // Two leaves, (0, v) and (v, 0), with v between their digests.
    let value: bigint, v: bigint, l0: bigint, l1: bigint;
    do {
      value = generateRevocationValue();
      v = computeRevocationCommitment(ISSUER, value);
      [l0, l1] = [leafHash(0n, v), leafHash(v, 0n)];
    } while (!(l0 < v && v < l1));
    const registry = createRevocationRegistry([v]);
    assert.strictEqual(registry.root, digest(l0, l1));

    // Without the leaf tag, (l0, l1) would hash to the root.
    const out = await circuitRoot(circuit, {
      issuerKeyBits: issuerKeyBits(ISSUER),
      value: toLimbs(value),
      leafValue: toLimbs(l0),
      leafNextValue: toLimbs(l1),
      leafIndex: 0n,
      depth: 0n,
      siblings: Array.from({ length: MAX_DEPTH }, () => toLimbs(0n)),
    });
    assert.strictEqual(out, leafHash(l0, l1));
    assert.notStrictEqual(out, registry.root);
  });

  it("rejects an index bit at or above the depth", async () => {
    for (const n of [7, 2]) {
      const registry = createRevocationRegistry(randomCommitments(n));
      const witness = buildRevocationWitness(ISSUER, generateRevocationValue(), registry, MAX_DEPTH);
      const depth = Number(witness.revocationDepth);
      assert.ok(depth < MAX_DEPTH);

      for (let bit = depth; bit < MAX_DEPTH; bit++) {
        await circuit.expectFail({
          ...checkInputs(witness),
          leafIndex: witness.revocationLeafIndex | (1n << BigInt(bit)),
        });
      }
    }
  });

  it("rejects a low leaf that does not bracket the commitment", async () => {
    const revoked = randomCommitments(7);
    const registry = createRevocationRegistry(revoked);
    const witness = buildRevocationWitness(ISSUER, generateRevocationValue(), registry, MAX_DEPTH);
    const lowLeaf = (witness.revocationLeafValue[0] << 128n) | witness.revocationLeafValue[1];
    const other = revoked.find((v) => v !== lowLeaf)!;

    await circuit.expectFail(withLeafOf(witness, registry, other));
  });

  it("outputs a different root for a tampered path", async () => {
    const registry = createRevocationRegistry(randomCommitments(7));
    const witness = buildRevocationWitness(ISSUER, generateRevocationValue(), registry, MAX_DEPTH);
    witness.revocationSiblings[0] = toLimbs(1n);

    const w = await circuit.calculateWitness(checkInputs(witness));
    const out = await circuit.readWitnessSignals(w, ["root"]);
    assert.notDeepStrictEqual(out.root, toLimbs(registry.root));
  });
});

describe("RevocationCheck on a deep tree", () => {
  const DEEP = 12;
  let circuit: WitnessTester<any, ["root"]>;

  before(async () => {
    circuit = await circomkit.WitnessTester("RevocationCheck", {
      file: "components/revocation",
      template: "RevocationCheck",
      params: [DEEP],
      recompile: true,
    });
  });

  it("does not accept an inner node's children as a low leaf", async () => {
    const values = Array.from({ length: 1024 }, generateRevocationValue);
    const commitments = values.map((x) => computeRevocationCommitment(ISSUER, x));
    const registry = createRevocationRegistry(commitments);
    const levels = treeLevels(registry);
    const top = levels.length - 1;
    assert.strictEqual(levels[top]![0], registry.root);

    // Some node at level k >= 1 whose children bracket a revoked commitment.
    let found: { k: number; i: number; v: number } | undefined;
    for (let k = 1; k < top && !found; k++) {
      for (let i = 0; i < levels[k]!.length && i * (1 << k) < 1024 && !found; i++) {
        const [lc, rc] = [levels[k - 1]![2 * i]!, levels[k - 1]![2 * i + 1]!];
        const v = commitments.findIndex((c) => lc < c && c < rc);
        if (v >= 0) found = { k, i, v };
      }
    }
    assert.ok(found, "no node brackets a revoked commitment");
    const { k, i, v } = found;
    const [lc, rc] = [levels[k - 1]![2 * i]!, levels[k - 1]![2 * i + 1]!];
    assert.strictEqual(digest(lc, rc), levels[k]![i]);

    const path = Array.from({ length: top - k }, (_, j) => levels[k + j]![(i >> j) ^ 1]!);
    assert.strictEqual(walkUp(levels[k]![i]!, i, path), registry.root);

    const out = await circuitRoot(circuit, {
      issuerKeyBits: issuerKeyBits(ISSUER),
      value: toLimbs(values[v]!),
      leafValue: toLimbs(lc),
      leafNextValue: toLimbs(rc),
      leafIndex: BigInt(i),
      depth: BigInt(top - k),
      siblings: Array.from({ length: DEEP }, (_, j) => toLimbs(path[j] ?? 0n)),
    });
    assert.strictEqual(out, walkUp(leafHash(lc, rc), i, path));
    assert.notStrictEqual(out, registry.root);
  });
});

describe("Show with revocation", () => {
  let circuit: WitnessTester<any, ["expressionResult", "revocationRoot"]>;

  before(async () => {
    circuit = await circomkit.WitnessTester("Show", {
      file: "show",
      template: "Show",
      params: [2, 2, 8, 64, 8, MAX_DEPTH],
      recompile: true,
    });
  });

  it("outputs the revocation root", async () => {
    const mockData = await generateMockData({ circuitParams: [2048, 2000, 4, 50, 128] });
    const nonce = "revocation-show-nonce";
    const inputs = generateShowInputs(
      generateShowCircuitParams(mockData.circuitParams),
      nonce,
      signDeviceNonce(nonce, mockData.devicePrivateKey),
      mockData.deviceKey,
      [],
      [],
      [0n],
    );
    await bindPredicateName(inputs, 0, 0, "name");
    const registry = createRevocationRegistry(randomCommitments(5));
    // generateShowInputs proves membership of DEFAULT_TEST_ISSUER, so the commitment is under that key.
    const witness = buildRevocationWitness(ISSUER, mockData.revocationValue, registry, MAX_DEPTH);

    // The Show .sym is too large for circomkit's output check, so read the root by index.
    const showWitness = await circuit.calculateWitness({ ...inputs, ...witness });
    await circuit.expectConstraintPass(showWitness);
    assert.deepStrictEqual(
      await witnessValues(circuit, showWitness, ["main.revocationRoot[0]", "main.revocationRoot[1]"]),
      toLimbs(registry.root),
    );
  });

  it("rejects a credential whose commitment under its issuer is revoked", async () => {
    const mockData = await generateMockData({ circuitParams: [2048, 2000, 4, 50, 128] });
    const nonce = "revocation-show-nonce";
    const inputs = generateShowInputs(
      generateShowCircuitParams(mockData.circuitParams),
      nonce,
      signDeviceNonce(nonce, mockData.devicePrivateKey),
      mockData.deviceKey,
      [],
      [],
      [0n],
    );
    await bindPredicateName(inputs, 0, 0, "name");
    const commitment = computeRevocationCommitment(ISSUER, mockData.revocationValue);
    const registry = createRevocationRegistry([...randomCommitments(4), commitment]);
    const witness = buildRevocationWitness(ISSUER, mockData.revocationValue, createRevocationRegistry(), MAX_DEPTH);

    // The membership path of the revoked commitment, under Show's input names.
    const proof = registry.generateProof(commitment);
    await circuit.expectFail({
      ...inputs,
      ...witness,
      revocationLeafValue: toLimbs(proof.leaf.value),
      revocationLeafNextValue: toLimbs(proof.leaf.nextValue),
      revocationLeafIndex: BigInt(proof.leafIndex),
      revocationDepth: BigInt(proof.siblings.length),
      revocationSiblings: Array.from({ length: MAX_DEPTH }, (_, i) => toLimbs(proof.siblings[i] ?? 0n)),
    });
  });
});

describe("JWT revocation value extraction", () => {
  const PARAMS = [2048, 2000, 4, 50, 128];
  let circuit: WitnessTester<any, any>;

  before(async () => {
    circuit = await circomkit.WitnessTester("JWT", {
      file: "jwt",
      template: "JWT",
      params: PARAMS,
      recompile: true,
    });
  });

  it("extracts the signed revocation value as [hi, lo] limbs", async () => {
    const mockData = await generateMockData({ circuitParams: PARAMS });
    const witness = await circuit.calculateWitness(mockData.circuitInputs);
    await circuit.expectConstraintPass(witness);

    assert.deepStrictEqual(
      await witnessValues(circuit, witness, ["main.RevocationValue[0]", "main.RevocationValue[1]"]),
      toLimbs(mockData.revocationValue),
    );
  });

  it("rejects an index that does not point at the anchor", async () => {
    const mockData = await generateMockData({ circuitParams: PARAMS });
    const inputs = { ...mockData.circuitInputs };
    inputs.revocationValueIndex += 1;

    await circuit.expectFail(inputs);
  });
});
