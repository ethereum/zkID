import { describe, expect, it } from "vitest";
import { InputError } from "../src/errors.js";
import {
  JWT_PARAMS_BY_SIZE,
  maxSigningInputLength,
  selectVcSizeForSigningInput,
  type VcSize,
} from "../src/sizing.js";
import { sha256Pad } from "../src/utils.js";

const profiles = [
  { size: "1k", limit: 1271, next: "2k" },
  { size: "2k", limit: 2039, next: "4k" },
  { size: "4k", limit: 4087, next: "8k" },
  { size: "8k", limit: 8183, next: undefined },
] as const satisfies readonly { size: VcSize; limit: number; next: VcSize | undefined }[];

describe("JWT signing length profile boundaries", () => {
  it.each(profiles)("$size accepts $limit signing bytes and pads to its full message length", ({ size, limit }) => {
    const params = JWT_PARAMS_BY_SIZE[size];
    expect(maxSigningInputLength(params)).toBe(limit);
    expect(sha256Pad(new Uint8Array(limit).fill(65), params.maxMessageLength)[1]).toBe(
      params.maxMessageLength,
    );
  });

  it.each(profiles)("selects $size at $limit signing bytes", ({ size, limit }) => {
    expect(selectVcSizeForSigningInput(limit, 100)).toBe(size);
  });

  it.each(profiles.filter((p) => p.next))("selects $next one byte past the $size limit", ({ limit, next }) => {
    expect(selectVcSizeForSigningInput(limit + 1, 100)).toBe(next);
  });

  it("rejects 8184 signing bytes", () => {
    expect(() => selectVcSizeForSigningInput(8184, 100)).toThrow(InputError);
  });

  it.each([
    { signingLength: 1005, payloadLength: 960, expectedSize: "1k" },
    { signingLength: 1006, payloadLength: 961, expectedSize: "2k" },
  ])(
    "selects $expectedSize for $signingLength signing bytes with a $payloadLength-char payload",
    ({ signingLength, payloadLength, expectedSize }) => {
      expect(selectVcSizeForSigningInput(signingLength, payloadLength)).toBe(expectedSize);
    },
  );

  it("rejects a payload longer than the largest profile's maxB64PayloadLength", () => {
    expect(() => selectVcSizeForSigningInput(8046, 8001)).toThrow(InputError);
  });
});
