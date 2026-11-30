/**
 * ExtractModulusShift: the user modulus read by one shift of the TBS.
 *
 * The shift is a rotation, so the template must keep the whole INTEGER inside
 * its window; these tests cover that bound, the pinned DER header and the byte
 * range check.
 */
import { WitnessTester } from "circomkit";
import { circomkit } from "../common";

const WINDOW = 768;
const N_BITS = 121n;
const K_LIMBS = 17;
const HEADER = [0x02, 0x82, 0x01, 0x01, 0x00];
const INTEGER_LENGTH = HEADER.length + 256;
const LAST_OFFSET = WINDOW - INTEGER_LENGTH; // 507

const modulus = Array.from({ length: 256 }, (_, i) => (i * 37 + 11) % 256);

/** A window of filler bytes with the INTEGER written at `offset`, cyclically. */
function windowWith(offset: number): bigint[] {
  const bytes = Array.from({ length: WINDOW }, (_, i) => BigInt((i * 5 + 3) % 256));
  [...HEADER, ...modulus].forEach((b, i) => {
    bytes[(offset + i) % WINDOW] = BigInt(b);
  });
  return bytes;
}

function limbs(bytes: number[]): bigint[] {
  let value = bytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
  return Array.from({ length: K_LIMBS }, () => {
    const limb = value & ((1n << N_BITS) - 1n);
    value >>= N_BITS;
    return limb;
  });
}

describe("ExtractModulusShift", function () {
  let circuit: WitnessTester<["in", "modulusTagOffset"], ["out"]>;

  before(async function () {
    this.timeout(900_000);
    circuit = await circomkit.WitnessTester("extractModulusShift", {
      file: "utils/extractModulusShift",
      template: "ExtractModulusShift",
      params: [WINDOW, Number(N_BITS), K_LIMBS, 2048],
    });
  });

  for (const offset of [0, 249, 493, LAST_OFFSET]) {
    it(`extracts the modulus of an INTEGER at offset ${offset}`, async function () {
      await circuit.expectPass(
        { in: windowWith(offset), modulusTagOffset: BigInt(offset) },
        { out: limbs(modulus) }
      );
    });
  }

  for (const offset of [LAST_OFFSET + 1, 600]) {
    it(`rejects an INTEGER wrapping past the window from offset ${offset}`, async function () {
      await circuit.expectFail({
        in: windowWith(offset),
        modulusTagOffset: BigInt(offset),
      });
    });
  }

  for (let i = 0; i < HEADER.length; i++) {
    it(`rejects an altered header byte ${i}`, async function () {
      const bytes = windowWith(249);
      bytes[249 + i] ^= 1n;
      await circuit.expectFail({ in: bytes, modulusTagOffset: 249n });
    });
  }

  it("rejects a modulus entry that is not a byte", async function () {
    const bytes = windowWith(249);
    bytes[249 + HEADER.length + 10] = 256n;
    await circuit.expectFail({ in: bytes, modulusTagOffset: 249n });
  });

  it("rejects an offset one byte past the tag", async function () {
    await circuit.expectFail({ in: windowWith(249), modulusTagOffset: 250n });
  });
});
