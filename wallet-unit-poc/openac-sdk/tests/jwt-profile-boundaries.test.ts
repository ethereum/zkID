import { describe, expect, it } from "vitest";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2";
import { InputError } from "../src/errors.js";
import { Credential } from "../src/credential.js";
import { buildJwtCircuitInputs } from "../src/inputs/jwt-input-builder.js";
import { JWT_PARAMS_BY_SIZE, VC_SIZES, selectVcSizeForSigningInput } from "../src/sizing.js";
import { DEFAULT_JWT_PARAMS, type JwtCircuitParams } from "../src/types.js";
import { generateDummyCredential } from "../src/testing/dummy-credential.js";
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

// SHA-256 pads to a multiple of 64 with at least 9 extra bytes.
function paddedLength(signingLength: number): number {
  return Math.ceil((signingLength + 9) / 64) * 64;
}

function oracle(signingLength: number, payloadLength: number) {
  return VC_SIZES.find((size) => {
    const params = JWT_PARAMS_BY_SIZE[size];
    return (
      paddedLength(signingLength) <= params.maxMessageLength &&
      payloadLength <= params.maxB64PayloadLength
    );
  });
}

// Signs a credential whose `header.payload` is exactly `signingLength` chars.
function buildSignedSdJwt(signingLength: number) {
  const disclosure = base64urlEncode(
    new TextEncoder().encode(JSON.stringify(["long-salt-for-two-block-padding-fixture", "age", "25"])),
  );
  const digest = base64urlEncode(sha256(new TextEncoder().encode(disclosure)));
  const basePayload = (pad: string) => ({
    sub: "did:key:test",
    iss: "did:key:issuer",
    cnf: { jwk: { kty: "EC" as const, crv: "P-256" as const, x: ISSUER_PUBLIC_KEY.x, y: ISSUER_PUBLIC_KEY.y } },
    revocation_value: encodeRevocationValue(1n),
    vc: { credentialSubject: { _sd: [digest], _sd_alg: "sha-256", pad } },
  });
  const emptyPayloadLen = JSON.stringify(basePayload("")).length;
  const emptyHeaderLen = JSON.stringify({ alg: "ES256", kid: "" }).length;
  const rawLength = (b64Length: number) => Math.floor((b64Length * 3) / 4);

  let payloadLen = 600;
  while (payloadLen % 4 === 1 || (signingLength - 1 - payloadLen) % 4 === 1) payloadLen++;
  const headerLen = signingLength - 1 - payloadLen;

  const header = { alg: "ES256", kid: "k".repeat(rawLength(headerLen) - emptyHeaderLen) };
  const payload = basePayload("a".repeat(rawLength(payloadLen) - emptyPayloadLen));
  const b64Header = base64urlEncode(new TextEncoder().encode(JSON.stringify(header)));
  const b64Payload = base64urlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  expect(`${b64Header}.${b64Payload}`.length).toBe(signingLength);

  const signingInput = `${b64Header}.${b64Payload}`;
  const sig = p256.sign(sha256(signingInput), ISSUER_PRIV);
  const jwt = `${signingInput}.${base64urlEncode(sig.toCompactRawBytes())}`;
  return Credential.parse(jwt, [disclosure]);
}

function build(params: JwtCircuitParams, credential: Credential) {
  return buildJwtCircuitInputs(
    credential,
    ISSUER_PUBLIC_KEY,
    params,
    credential.disclosureHashes,
    [1, 0],
    [1, 1],
  );
}

describe("selectVcSizeForSigningInput against the SHA-256 padding rule", () => {
  const signingPoints = new Set([0, 1, 100]);
  const payloadPoints = new Set([0, 1, 100]);
  for (const size of VC_SIZES) {
    const { maxMessageLength, maxB64PayloadLength } = JWT_PARAMS_BY_SIZE[size];
    for (const d of [-1, 0, 1]) {
      signingPoints.add(maxMessageLength - 9 + d);
      payloadPoints.add(maxB64PayloadLength + d);
    }
  }
  // Multiples of 64 sit just above the signing limit, where the padded length jumps.
  for (const size of VC_SIZES) signingPoints.add(JWT_PARAMS_BY_SIZE[size].maxMessageLength);

  const grid = [...signingPoints].flatMap((s) => [...payloadPoints].map((p) => [s, p] as const));

  it(`matches the oracle on all ${grid.length} grid points`, () => {
    const mismatches: string[] = [];
    for (const [signing, payload] of grid) {
      const expected = oracle(signing, payload);
      let actual: string;
      try {
        actual = selectVcSizeForSigningInput(signing, payload);
      } catch (e) {
        actual = e instanceof InputError && e.code === "PARAMS_EXCEEDED" ? "throws" : `other error: ${e}`;
      }
      if (actual !== (expected ?? "throws")) {
        mismatches.push(`(${signing}, ${payload}): expected ${expected ?? "throws"}, got ${actual}`);
      }
    }
    expect(mismatches).toEqual([]);
  });
});

describe("buildJwtCircuitInputs at the signing-input limit", () => {
  const profiles = [
    ...VC_SIZES.map((size) => ({ name: size, params: JWT_PARAMS_BY_SIZE[size] })),
    { name: "DEFAULT_JWT_PARAMS", params: DEFAULT_JWT_PARAMS },
  ];

  it.each(profiles)("$name builds at maxMessageLength - 9 and pads to maxMessageLength", ({ params }) => {
    const credential = buildSignedSdJwt(params.maxMessageLength - 9);
    expect(build(params, credential).messageLength).toBe(params.maxMessageLength);
  });

  it.each(profiles)("$name rejects maxMessageLength - 8 with PARAMS_EXCEEDED", ({ params }) => {
    const credential = buildSignedSdJwt(params.maxMessageLength - 8);
    expect(() => build(params, credential)).toThrow(InputError);
    expect(() => build(params, credential)).toThrowError(expect.objectContaining({ code: "PARAMS_EXCEEDED" }));
  });
});

describe("generateDummyCredential size selection", () => {
  it.each(VC_SIZES)("a %s dummy credential selects %s", (size) => {
    const cred = generateDummyCredential({ size });
    const b64PayloadLength = cred.jwt.split(".")[1].length;
    expect(selectVcSizeForSigningInput(cred.meta.signingInputByteLength, b64PayloadLength)).toBe(size);
  });
});
