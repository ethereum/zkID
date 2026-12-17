import { WitnessTester } from "circomkit";
import { circomkit } from "../common";
import { loadInput } from "../common/fixtures";
import assert from "assert";
import {
  generateKeyPairSync,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import {
  bigIntToChunkedBytes,
  bytesToBigInt,
} from "@zk-email/helpers/dist/binaryFormat";

const N_BITS = 121;
const K_LIMBS = 17;

const limbs = (bytes: Buffer): bigint[] =>
  bigIntToChunkedBytes(bytesToBigInt(bytes), N_BITS, K_LIMBS).map(BigInt);

function makeCard() {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const modulus = Buffer.from(
    publicKey.export({ format: "jwk" }).n!,
    "base64url"
  );
  return { privateKey, userPkLimbs: limbs(modulus) };
}

const sign = (message: Buffer, key: KeyObject): bigint[] =>
  limbs(cryptoSign("sha256", message, key));

/** The single SHA-256 block of a 31-byte message. */
function block(message: Buffer): bigint[] {
  assert.strictEqual(message.length, 31);
  const out = Buffer.alloc(64);
  message.copy(out);
  out[31] = 0x80;
  out[63] = 0xf8;
  return [...out].map(BigInt);
}

const pack = (message: Buffer): bigint =>
  bytesToBigInt(Buffer.from(message).reverse());

const APP_ID = Buffer.from("test.app.id".padEnd(31, "."));
const CHALLENGE = Buffer.from("session-challenge".padEnd(31, "#"));

describe("UserSigRSA256 (rs2048)", function () {
  let circuit: WitnessTester<any, any>;
  let card: ReturnType<typeof makeCard>;
  let other: ReturnType<typeof makeCard>;
  let input: Record<string, any>;

  before(async function () {
    this.timeout(900_000);
    card = makeCard();
    other = makeCard();
    input = {
      appIdTbs: block(APP_ID),
      appIdSignature: sign(APP_ID, card.privateKey),
      challengeTbs: block(CHALLENGE),
      challengeSignature: sign(CHALLENGE, card.privateKey),
      userPkLimbs: card.userPkLimbs,
      pkBlind: 123456789n,
    };
    circuit = await circomkit.WitnessTester("userSigRS2048", {
      file: "userSig",
      template: "UserSigRSA256",
      params: [121, 17],
    });
  });

  const rejects = (changes: Record<string, any>) =>
    assert.rejects(circuit.calculateWitness({ ...input, ...changes }));

  it("accepts the bundled fixture", async function () {
    const witness = await circuit.calculateWitness(loadInput("user_sig_rs2048"));
    await circuit.expectConstraintPass(witness);
  });

  it("accepts two signatures by one card and outputs both messages", async function () {
    const witness = await circuit.calculateWitness(input);
    await circuit.expectConstraintPass(witness);
    // witness[0] is the constant 1, then the outputs in declaration order.
    assert.strictEqual(witness[3], pack(APP_ID));
    assert.strictEqual(witness[4], pack(CHALLENGE));
  });

  it("derives the nullifier from the app_id signature only", async function () {
    const other = Buffer.from("another-session".padEnd(31, "#"));
    const first = await circuit.calculateWitness(input);
    const second = await circuit.calculateWitness({
      ...input,
      challengeTbs: block(other),
      challengeSignature: sign(other, card.privateKey),
    });
    assert.strictEqual(first[1], second[1], "pkCommit");
    assert.strictEqual(first[2], second[2], "nullifier");
    assert.notStrictEqual(first[4], second[4], "challengePacked");
  });

  it("rejects an app_id signature over another message", async function () {
    await rejects({ appIdSignature: input.challengeSignature });
  });

  it("rejects a challenge signature over another message", async function () {
    await rejects({ challengeSignature: input.appIdSignature });
  });

  it("rejects a challenge signature by another card", async function () {
    await rejects({
      challengeSignature: sign(CHALLENGE, other.privateKey),
    });
  });

  it("rejects a changed challenge", async function () {
    const changed = Buffer.from(CHALLENGE);
    changed[0] ^= 1;
    await rejects({ challengeTbs: block(changed) });
  });

  it("rejects non-canonical padding on either message", async function () {
    for (const field of ["appIdTbs", "challengeTbs"] as const) {
      const padded = [...input[field]];
      padded[40] = 1n;
      await rejects({ [field]: padded });
    }
  });
});
