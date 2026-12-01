import assert from "assert";
import { sha256Pad } from "@zk-email/helpers";
import type { WitnessTester } from "circomkit";
import { circomkit } from "../common/index.ts";

const EXTRACTOR_FILE = "jwt_tx_builder/header-payload-extractor";
const PERIOD = ".".charCodeAt(0);

const PROFILES = [
  { name: "1k", maxMessageLength: 1280, maxB64PayloadLength: 960, capsMessageLength: false },
  { name: "2k", maxMessageLength: 2048, maxB64PayloadLength: 2000, capsMessageLength: true },
  { name: "4k", maxMessageLength: 4096, maxB64PayloadLength: 4000, capsMessageLength: true },
  { name: "8k", maxMessageLength: 8192, maxB64PayloadLength: 8000, capsMessageLength: true },
];

// Pads the header with `kid` and picks a split where neither base64url length is 1 mod 4.
function signingFixture(signingLength: number, maxMessageLength: number, maxB64PayloadLength: number) {
  const rawLength = (b64Length: number) => Math.floor((b64Length * 3) / 4);
  const emptyPayloadLength = JSON.stringify({ sub: "example", description: "" }).length;
  const emptyHeaderLength = JSON.stringify({ alg: "ES256", kid: "" }).length;

  let payloadLength = Math.min(maxB64PayloadLength - 4, Math.floor(signingLength / 2));
  while (payloadLength % 4 === 1 || (signingLength - 1 - payloadLength) % 4 === 1) payloadLength--;
  const headerLength = signingLength - 1 - payloadLength;

  const header = Buffer.from(
    JSON.stringify({ alg: "ES256", kid: "k".repeat(rawLength(headerLength) - emptyHeaderLength) }),
  ).toString("base64url");
  const payload = Buffer.from(
    JSON.stringify({ sub: "example", description: "a".repeat(rawLength(payloadLength) - emptyPayloadLength) }),
  );
  const encoded = payload.toString("base64url");
  const raw = Buffer.from(`${header}.${encoded}`, "ascii");
  const [message, messageLength] = sha256Pad(raw, maxMessageLength);

  assert.strictEqual(raw.length, signingLength);
  assert.strictEqual(encoded.length, payloadLength);
  assert.ok(encoded.length <= maxB64PayloadLength);
  assert.strictEqual(raw.filter((byte) => byte === PERIOD).length, 1);

  return { input: { message: Array.from(message), messageLength, periodIndex: header.length }, payload };
}

for (const { name, maxMessageLength, maxB64PayloadLength, capsMessageLength } of PROFILES) {
  describe(`JWT ${name} PayloadExtractor at maxMessageLength ${maxMessageLength}`, () => {
    let circuit: WitnessTester<["message", "messageLength", "periodIndex"], ["payload"]>;

    before(async () => {
      circuit = await circomkit.WitnessTester(`JWT${name}MaxMessageLength`, {
        file: EXTRACTOR_FILE,
        template: "PayloadExtractor",
        params: [maxMessageLength, maxB64PayloadLength],
        recompile: true,
      });
    });

    const cases = [
      { raw: maxMessageLength - 73, padded: maxMessageLength - 64 },
      { raw: maxMessageLength - 72, padded: maxMessageLength },
      { raw: maxMessageLength - 10, padded: maxMessageLength },
      { raw: maxMessageLength - 9, padded: maxMessageLength },
    ];

    for (const { raw, padded } of cases) {
      it(`decodes ${raw} signing bytes padded to ${padded} bytes`, async () => {
        const { input, payload } = signingFixture(raw, maxMessageLength, maxB64PayloadLength);
        assert.strictEqual(input.messageLength, padded);

        const expected = Buffer.alloc((maxB64PayloadLength * 3) / 4);
        expected.set(payload);
        await circuit.expectPass(input, { payload: Array.from(expected) });
      });
    }

    if (capsMessageLength) {
      for (const excess of [1, 64]) {
        it(`rejects messageLength ${maxMessageLength} + ${excess}`, async () => {
          const { input } = signingFixture(maxMessageLength - 9, maxMessageLength, maxB64PayloadLength);
          input.messageLength = maxMessageLength + excess;
          await circuit.expectFail(input);
        });
      }
    }
  });
}
