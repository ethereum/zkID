import { describe, it, expect, beforeAll } from "vitest";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { Credential } from "../src/credential.js";
import { buildJwtCircuitInputs } from "../src/inputs/jwt-input-builder.js";
import { generateDummyCredential } from "../src/testing/dummy-credential.js";
import { JWT_PARAMS_BY_SIZE } from "../src/sizing.js";
import { DEFAULT_JWT_PARAMS } from "../src/types.js";
import { WitnessCalculator } from "../src/witness-calculator.js";
import { base64Decode, utf8Encode } from "../src/utils.js";

const ASSETS_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "assets");

const ISSUERS = [
  ["ASCII", "Jose"],
  ["2-byte", "José"],
  ["3-byte", "王小明"],
  ["4-byte", "😀"],
] as const;

function buildInputs(issuer: string, params = JWT_PARAMS_BY_SIZE["1k"]) {
  const cred = generateDummyCredential({ size: "1k", issuer });
  const credential = Credential.parse(cred.jwt, cred.disclosures);
  const inputs = buildJwtCircuitInputs(
    credential,
    cred.issuerPublicKey,
    params,
    credential.disclosureHashes,
    [0, 0],
    [],
  );
  return { credential, inputs };
}

describe("buildJwtCircuitInputs UTF-8 offsets", () => {
  describe.each(ISSUERS)("%s issuer", (_label, issuer) => {
    it("indexes the payload in bytes", () => {
      const { credential, inputs } = buildInputs(issuer);
      const payloadBytes = base64Decode(credential.b64Payload);
      const patterns = ['"x":"', '"y":"', ...credential.disclosureHashes];

      expect(inputs.matchesCount).toBe(patterns.length);
      for (let i = 0; i < inputs.matchesCount; i++) {
        const expected = utf8Encode(patterns[i]!);
        const start = inputs.matchIndex[i]!;
        const length = inputs.matchLength[i]!;

        expect(payloadBytes.slice(start, start + length)).toEqual(expected);
        expect(
          inputs.matchSubstring[i]!.slice(0, length).map(Number),
        ).toEqual(Array.from(expected));
      }
    });
  });

  describe("default witness profile", () => {
    let calculator: WitnessCalculator;

    beforeAll(async () => {
      calculator = new WitnessCalculator(ASSETS_DIR);
      await calculator.init();
    });

    it("accepts an ASCII issuer", async () => {
      const { inputs } = buildInputs("Jose", DEFAULT_JWT_PARAMS);
      const witness = await calculator.calculateJwtWitness(inputs);
      expect(witness[0]).toBe(1n);
    });

    // A lone "😀" puts "-" in the base64url payload, which the circuit's base64 lookup rejects.
    it.each(["José", "王小明", "a😀"])("accepts the issuer %s", async (issuer) => {
      const { inputs } = buildInputs(issuer, DEFAULT_JWT_PARAMS);
      const witness = await calculator.calculateJwtWitness(inputs);
      expect(witness[0]).toBe(1n);
    });
  });
});
