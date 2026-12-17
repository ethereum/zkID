import { execFileSync } from "child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath, pathToFileURL } from "url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const SDK_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");

// Vitest resolves bare file paths in import(), so it hides this problem. These
// tests run the built package with plain Node instead.
describe("WitnessCalculator.init() under plain Node", () => {
  let root: string;

  // "#" starts a fragment in a URL, so an unescaped path breaks on every OS.
  // On Windows any path breaks, because "C:" is read as a URL scheme.
  beforeAll(() => {
    root = mkdtempSync(join(SDK_DIR, "tmp#"));
    mkdirSync(join(root, "assets"));
    cpSync(join(SDK_DIR, "dist"), join(root, "dist"), { recursive: true });
    for (const file of ["witness_calculator.js", "package.json"]) {
      cpSync(join(SDK_DIR, "assets", file), join(root, "assets", file));
    }
  });

  afterAll(() => rmSync(root, { recursive: true, force: true }));

  function init(packageDir: string): string {
    const entry = pathToFileURL(join(packageDir, "dist", "index.js")).href;
    const script = `
      const { WitnessCalculator } = await import(${JSON.stringify(entry)});
      await new WitnessCalculator().init();
      console.log("ready");
    `;
    return execFileSync(process.execPath, ["--input-type=module", "-e", script], {
      cwd: SDK_DIR,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  }

  it("loads from the package directory", () => {
    expect(init(SDK_DIR)).toBe("ready");
  });

  it("loads from a path with URL-reserved characters", () => {
    expect(init(root)).toBe("ready");
  });
});
