import { describe, it, expect } from "vitest";

import { acceptIssuerRoots, createIssuerRegistry } from "../src/index.js";

describe("acceptIssuerRoots", () => {
  it("accepts exactly the listed roots", () => {
    const check = acceptIssuerRoots([5n, 7n]);

    expect(check(5n)).toBe(true);
    expect(check(6n)).toBe(false);
  });

  it("rejects an empty root list", () => {
    expect(() => acceptIssuerRoots([])).toThrow(
      expect.objectContaining({ code: "INVALID_ISSUER_ROOTS" }),
    );
  });

  it("rejects an empty registry's root", () => {
    expect(() => acceptIssuerRoots([createIssuerRegistry().root])).toThrow(
      expect.objectContaining({ code: "INVALID_ISSUER_ROOTS" }),
    );
  });
});
