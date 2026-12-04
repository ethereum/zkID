import { describe, expect, it } from "vitest";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2";
import { InputError } from "../src/errors.js";
import { Credential } from "../src/credential.js";
import { Prover } from "../src/prover.js";
import { WasmBridge } from "../src/wasm-bridge.js";
import { WitnessCalculator } from "../src/witness-calculator.js";
import { buildJwtCircuitInputs } from "../src/inputs/jwt-input-builder.js";
import { JWT_PARAMS_BY_SIZE, selectVcSizeForSigningInput, type VcSize } from "../src/sizing.js";
import { base64urlEncode, bigintToBytes } from "../src/utils.js";
import { encodeRevocationValue } from "../src/revocation.js";

const ISSUER_PRIV = bigintToBytes(
  0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef1n,
  32,
);
const ISSUER_PUB_POINT = p256.ProjectivePoint.fromPrivateKey(ISSUER_PRIV).toAffine();
const ISSUER_PUBLIC_KEY = {
  kty: "EC" as const,
  crv: "P-256" as const,
  x: base64urlEncode(bigintToBytes(ISSUER_PUB_POINT.x, 32)),
  y: base64urlEncode(bigintToBytes(ISSUER_PUB_POINT.y, 32)),
};

function buildSignedSdJwt(
  headerObj: Record<string, unknown>,
  targetB64PayloadLength: number,
) {
  const disclosure = base64urlEncode(
    new TextEncoder().encode(JSON.stringify(["long-salt-for-two-block-padding-fixture", "age", "25"])),
  );
  const digest = base64urlEncode(sha256(new TextEncoder().encode(disclosure)));

  const basePayload = (pad: string) => ({
    sub: "did:key:test",
    iss: "did:key:issuer",
    cnf: {
      jwk: {
        kty: "EC" as const,
        crv: "P-256" as const,
        x: ISSUER_PUBLIC_KEY.x,
        y: ISSUER_PUBLIC_KEY.y,
      },
    },
    revocation_value: encodeRevocationValue(1n),
    vc: {
      credentialSubject: {
        _sd: [digest],
        _sd_alg: "sha-256",
        pad,
      },
    },
  });

  const emptyLen = JSON.stringify(basePayload("")).length;
  const rawPayloadLen = Math.floor((targetB64PayloadLength * 3) / 4);
  const payloadObj = basePayload("a".repeat(rawPayloadLen - emptyLen));
  const b64Header = base64urlEncode(new TextEncoder().encode(JSON.stringify(headerObj)));
  const b64Payload = base64urlEncode(new TextEncoder().encode(JSON.stringify(payloadObj)));
  expect(b64Payload.length).toBe(targetB64PayloadLength);

  const signingInput = `${b64Header}.${b64Payload}`;
  const sig = p256.sign(sha256(signingInput), ISSUER_PRIV);
  const jwt = `${signingInput}.${base64urlEncode(sig.toCompactRawBytes())}`;
  const credential = Credential.parse(jwt, [disclosure]);

  return {
    credential,
    jwt,
    disclosures: [disclosure],
    signingLength: signingInput.length,
    b64PayloadLength: b64Payload.length,
  };
}

// A 233-byte header encodes to 311 chars, so with a 960-char payload the signing input is 1272 bytes.
const KID_HEADER = {
  alg: "ES256",
  kid: "k".repeat(233 - JSON.stringify({ alg: "ES256", kid: "" }).length),
};

describe("SDK profile selection vs maxB64PayloadLength", () => {
  const standardHeader = { alg: "ES256", typ: "vc+sd-jwt" };

  function build(selected: VcSize, credential: Credential) {
    return buildJwtCircuitInputs(
      credential,
      ISSUER_PUBLIC_KEY,
      JWT_PARAMS_BY_SIZE[selected],
      credential.disclosureHashes,
      [1, 0],
      [1, 1],
    );
  }

  it.each([
    { label: "960 chars with the standard header", header: standardHeader, payloadLen: 960, expected: "1k" },
    { label: "964 chars with the standard header", header: standardHeader, payloadLen: 964, expected: "2k" },
    { label: "1026 chars with the standard header", header: standardHeader, payloadLen: 1026, expected: "2k" },
    { label: "4002 chars with the minimal header", header: { alg: "ES256" }, payloadLen: 4002, expected: "8k" },
  ])("selects $expected for a payload of $label and builds inputs", ({ header, payloadLen, expected }) => {
    const { credential, signingLength, b64PayloadLength } = buildSignedSdJwt(header, payloadLen);
    const selected = selectVcSizeForSigningInput(signingLength, b64PayloadLength);

    expect(selected).toBe(expected);
    expect(() => build(selected, credential)).not.toThrow();
  });

  it("selects 2k for 2039 signing bytes and pads to 2048", () => {
    const { credential, signingLength, b64PayloadLength } = buildSignedSdJwt(standardHeader, 1994);
    expect(signingLength).toBe(2039);

    const selected = selectVcSizeForSigningInput(signingLength, b64PayloadLength);
    expect(selected).toBe("2k");
    expect(build(selected, credential).messageLength).toBe(2048);
  });

  it("rejects a 1272-byte signing input on 1k params with an InputError", () => {
    const { credential, signingLength } = buildSignedSdJwt(KID_HEADER, 960);
    expect(signingLength).toBe(1272);

    expect(() => build("1k", credential)).toThrow(InputError);
  });
});

describe("Prover.precompute profile routing", () => {
  const standardHeader = { alg: "ES256", typ: "vc+sd-jwt" };
  const STOP = "witness stub reached";

  class RecordingWitnessCalculator extends WitnessCalculator {
    requested: VcSize | undefined;

    override async calculateJwtWitnessWtns(_inputs: unknown, size?: VcSize): Promise<Uint8Array> {
      this.requested = size;
      throw new Error(STOP);
    }
  }

  const keys = {
    prepareProvingKey: new Uint8Array(),
    prepareVerifyingKey: new Uint8Array(),
    showProvingKey: new Uint8Array(),
    showVerifyingKey: new Uint8Array(),
    verifyingKeys() {
      throw new Error("unused");
    },
    serialize() {
      throw new Error("unused");
    },
  };

  it.each([
    { label: "964-char payload, decided by the payload length", header: standardHeader, payloadLen: 964, expected: "2k" },
    { label: "1272-byte signing input, decided by the signing length", header: KID_HEADER, payloadLen: 960, expected: "2k" },
    { label: "960-char payload with 1005 signing bytes", header: standardHeader, payloadLen: 960, expected: "1k" },
  ])("asks the witness calculator for $expected with a $label", async ({ header, payloadLen, expected }) => {
    const { jwt, disclosures } = buildSignedSdJwt(header, payloadLen);
    const calculator = new RecordingWitnessCalculator();
    const prover = new Prover(new WasmBridge(), calculator);

    await expect(
      prover.precompute({
        jwt,
        disclosures,
        issuerPublicKey: ISSUER_PUBLIC_KEY,
        keys,
        predicates: { claim: "age", op: ">=", value: 18 },
      }),
    ).rejects.toThrow(STOP);
    expect(calculator.requested).toBe(expected);
  });
});
