// Async loader and typed wrapper over the Spartan2 WASM module.
// Provides high-level API methods aligned with the zkID paper protocol:
// 1. loadKeys(baseUrl, vcSize)    Fetch pre-generated keys (one-time, by VC size)
// 2. precomputeFromWitness()      Prove Prepare circuit (once per credential)
// 3. precomputeShowFromWitness()  Prove Show circuit (once per credential)
// 4. present()                    Reblind both proofs with shared randomness (per presentation)
// 5. verify()                     Verify both proofs + commitment check (per presentation)
//
// NOTE: Keys are generated offline via native CLI, not in browser.

import { WasmError } from "./errors.js";
import type { VcSize } from "./sizing.js";

export type { VcSize } from "./sizing.js";

// Pinned SHA-256 digests of the canonical OpenAC setup keys (matches the key
// set in ecdsa-spartan2/keys/ and the bundled assets). The key CDN is NOT
// trusted: any fetched key that does not match its pinned digest is rejected,
// so a compromised distribution path cannot substitute attacker parameters.
// Regenerate with: shasum -a 256 ecdsa-spartan2/keys/*_{proving,verifying}.key
const KEY_SHA256: Record<string, string> = {
  "1k_prepare_proving.key":
    "b225dc96464f94b836130dca9a68f3befa658fcd07b7a9ece4693ac7dd2c015d",
  "1k_prepare_verifying.key":
    "1bae782997da1d6333bbcce5448aa88907a5779739b94c060c0c8de6a0f9c125",
  "1k_show_proving.key":
    "2f8c3a3ed83410047a8b46f2a74a97d3fa819fd81766563408109138a53cdb96",
  "1k_show_verifying.key":
    "c88d52e2e1cb7a27e1ba950c85bca50fdd80663b7a4a70a32097a77113b8c7ac",
  "2k_prepare_proving.key":
    "5c812c01686f495cfd6eb350471b94546039d4095105341e8c9663ee346d236a",
  "2k_prepare_verifying.key":
    "a3d7c020d2a33d48f5ea2dc1ad0b4612460995d4f03b997857b7fa9e52b33a45",
  "2k_show_proving.key":
    "2f8c3a3ed83410047a8b46f2a74a97d3fa819fd81766563408109138a53cdb96",
  "2k_show_verifying.key":
    "c88d52e2e1cb7a27e1ba950c85bca50fdd80663b7a4a70a32097a77113b8c7ac",
  "4k_prepare_proving.key":
    "f35cd213039ca6f4521724d6ff0e1344f7cf6b39fe8b67f56c78febfcd134b3c",
  "4k_prepare_verifying.key":
    "8ee6da868b91be3886a0883ebd45168ab800e2ac914217b16531171e83726add",
  "4k_show_proving.key":
    "2f8c3a3ed83410047a8b46f2a74a97d3fa819fd81766563408109138a53cdb96",
  "4k_show_verifying.key":
    "c88d52e2e1cb7a27e1ba950c85bca50fdd80663b7a4a70a32097a77113b8c7ac",
  "8k_prepare_proving.key":
    "fe380e6260d106726afd37a97c402ae628db67857d3a6289110df38686b1f4d9",
  "8k_prepare_verifying.key":
    "f7329df285316279c104d6fadefb27172f4966352eed75826a9351b555b91fd8",
  "8k_show_proving.key":
    "2f8c3a3ed83410047a8b46f2a74a97d3fa819fd81766563408109138a53cdb96",
  "8k_show_verifying.key":
    "c88d52e2e1cb7a27e1ba950c85bca50fdd80663b7a4a70a32097a77113b8c7ac",
};

async function verifyKeyDigest(
  filename: string,
  bytes: Uint8Array<ArrayBuffer>,
  url: string,
): Promise<void> {
  const expected = KEY_SHA256[filename];
  if (!expected) {
    throw new WasmError(
      "KEY_INTEGRITY_FAILED",
      `No pinned digest for key file ${filename}; refusing to load it.`,
    );
  }
  const digest = new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-256", bytes),
  );
  const actual = Array.from(digest)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  if (actual !== expected) {
    throw new WasmError(
      "KEY_INTEGRITY_FAILED",
      `Key ${filename} from ${url} failed integrity check: expected sha256 ${expected}, got ${actual}.`,
    );
  }
}

interface WasmPrecomputeResult {
  proof: Uint8Array;
  instance: Uint8Array;
  witness: Uint8Array;
}

interface WasmPresentResult {
  prepare_proof: Uint8Array;
  prepare_instance: Uint8Array;
  show_proof: Uint8Array;
  show_instance: Uint8Array;
}

interface WasmVerifyResult {
  valid: boolean;
  prepare_public_values: string[];
  show_public_values: string[];
  error: string | null;
}

/**
 * Contract version between this SDK and the WASM build. Bump together with
 * `abi_version()` in wasm/src/lib.rs whenever the exported surface or the
 * verification semantics change.
 */
export const ABI_VERSION = 1;

interface OpenACWasmModule {
  init(): void;
  abi_version?: () => number;
  precompute_from_witness(
    pk: Uint8Array,
    witnessWtns: Uint8Array,
    vcSize: VcSize,
  ): WasmPrecomputeResult;
  precompute_show_from_witness(
    pk: Uint8Array,
    witnessWtns: Uint8Array,
  ): WasmPrecomputeResult;
  present(
    preparePk: Uint8Array,
    prepareInstance: Uint8Array,
    prepareWitness: Uint8Array,
    showPk: Uint8Array,
    showInstance: Uint8Array,
    showWitness: Uint8Array,
  ): WasmPresentResult;
  verify(
    prepareProof: Uint8Array,
    prepareVk: Uint8Array,
    prepareInstance: Uint8Array,
    showProof: Uint8Array,
    showVk: Uint8Array,
    showInstance: Uint8Array,
  ): WasmVerifyResult;
}

export interface SetupKeys {
  preparePk: Uint8Array;
  prepareVk: Uint8Array;
  showPk: Uint8Array;
  showVk: Uint8Array;
}

export interface PrecomputeState {
  proof: Uint8Array;
  instance: Uint8Array;
  witness: Uint8Array;
}

export interface PresentationProof {
  prepareProof: Uint8Array;
  prepareInstance: Uint8Array;
  showProof: Uint8Array;
  showInstance: Uint8Array;
}

export interface VerificationResult {
  valid: boolean;
  /** Prepare public IO: [pubKeyX, pubKeyY, decodeFlags[n], claimFormats[n]]. */
  preparePublicValues: string[];
  showPublicValues: string[];
  error?: string;
}

// Module objects whose instance has trapped. wasm-bindgen glue keeps one
// instance per JS realm and hands the same module object to every importer, so
// poisoning is keyed by module, not by bridge: a new WasmBridge over the same
// module would otherwise reuse the trapped instance and its memory.
const trappedModules = new WeakSet<object>();

function poisonedError(cause?: unknown): WasmError {
  return new WasmError(
    "WASM_POISONED",
    "WASM module trapped earlier and its memory cannot be trusted or reclaimed. Creating another WasmBridge does not help, since the module instance is shared per JS realm; run in a fresh Worker, JS realm or process.",
    cause,
  );
}

export class WasmBridge {
  private wasm: OpenACWasmModule | null = null;
  private initialized = false;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  initWithModule(module: any): void {
    if (this.initialized) return;
    const wasm = module as OpenACWasmModule;
    if (trappedModules.has(wasm)) throw poisonedError();
    WasmBridge.assertAbi(wasm);
    this.wasm = wasm;
    if (this.wasm?.init) {
      this.wasm.init();
    }
    this.initialized = true;
  }

  private static assertAbi(wasm: OpenACWasmModule): void {
    if (typeof wasm?.abi_version !== "function") {
      throw new WasmError(
        "WASM_ABI_MISMATCH",
        `WASM module does not export abi_version(); it is a stale build. Rebuild it (npm run build:wasm). SDK expects ABI version ${ABI_VERSION}.`,
      );
    }
    const actual = wasm.abi_version();
    if (actual !== ABI_VERSION) {
      throw new WasmError(
        "WASM_ABI_MISMATCH",
        `WASM ABI version ${actual} does not match the SDK's ${ABI_VERSION}. Rebuild the WASM module or update the SDK.`,
      );
    }
  }

  async init(wasmPath?: string): Promise<void> {
    if (this.initialized) return;

    if (wasmPath) {
      const module = await import(/* webpackIgnore: true */ wasmPath);
      this.wasm = module as OpenACWasmModule;
    } else {
      try {
        // The wasm/pkg/openac_wasm.js module is generated at build time by
        // `npm run build:wasm` (wasm-pack output, --target web). In Node the
        // wasm binary must be loaded explicitly; browsers auto-fetch via the
        // module's default export.
        // @ts-ignore wasm-pack output is generated at runtime by build:wasm
        const module = await import("../wasm/pkg/openac_wasm.js");
        const isNode = typeof process !== "undefined" && !!process.versions?.node;
        if (isNode && typeof module.initSync === "function") {
          const { readFile } = await import("fs/promises");
          const { fileURLToPath } = await import("url");
          const { dirname, join } = await import("path");
          const here = dirname(fileURLToPath(import.meta.url));
          const wasmBytes = await readFile(
            join(here, "..", "wasm", "pkg", "openac_wasm_bg.wasm"),
          );
          module.initSync({ module: wasmBytes });
        }
        this.wasm = module as OpenACWasmModule;
      } catch (e) {
        throw new WasmError(
          "WASM_LOAD_FAILED",
          `Could not load bundled WASM module: ${e instanceof Error ? e.message : String(e)}. Build it first (npm run build:wasm) or provide wasmPath/wasmModule.`,
        );
      }
    }

    if (this.wasm && trappedModules.has(this.wasm)) {
      this.wasm = null;
      throw poisonedError();
    }
    WasmBridge.assertAbi(this.wasm as OpenACWasmModule);
    if (this.wasm?.init) {
      this.wasm.init();
    }

    this.initialized = true;
  }

  get isInitialized(): boolean {
    return this.initialized;
  }

  private getWasm(): OpenACWasmModule {
    if (this.wasm && trappedModules.has(this.wasm)) throw poisonedError();
    if (!this.wasm || !this.initialized) {
      throw new WasmError(
        "WASM_NOT_INITIALIZED",
        "WASM module not initialized. Call init() first.",
      );
    }
    return this.wasm;
  }

  // Runs a WASM call and poisons the bridge if it traps. Only
  // WebAssembly.RuntimeError counts (matched by name: the tsconfig has no
  // WebAssembly types): an ordinary thrown Error is a wasm-bindgen-reported
  // failure that returned cleanly.
  private guard<T>(call: () => T): T {
    try {
      return call();
    } catch (e) {
      if (e instanceof Error && e.name === "RuntimeError") {
        if (this.wasm) trappedModules.add(this.wasm);
      }
      throw e;
    }
  }

  async loadKeys(baseUrl: string, vcSize: VcSize): Promise<SetupKeys> {
    const prefix = `${vcSize}_`;
    const keyFiles = [
      `${prefix}prepare_proving.key`,
      `${prefix}prepare_verifying.key`,
      `${prefix}show_proving.key`,
      `${prefix}show_verifying.key`,
    ];

    const fetchKey = async (filename: string): Promise<Uint8Array> => {
      const url = `${baseUrl}/${filename}`;
      const response = await fetch(url);
      if (!response.ok) {
        throw new WasmError(
          "KEY_LOAD_FAILED",
          `Failed to load key from ${url}: ${response.status} ${response.statusText}`,
        );
      }
      const buffer = await response.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      await verifyKeyDigest(filename, bytes, url);
      return bytes;
    };

    const keys = await Promise.all(keyFiles.map(fetchKey));
    const [preparePk, prepareVk, showPk, showVk] = keys as [
      Uint8Array,
      Uint8Array,
      Uint8Array,
      Uint8Array,
    ];

    return { preparePk, prepareVk, showPk, showVk };
  }

  async precomputeFromWitness(
    preparePk: Uint8Array,
    witnessWtns: Uint8Array,
    vcSize: VcSize,
  ): Promise<PrecomputeState> {
    const wasm = this.getWasm();
    const result = this.guard(() =>
      wasm.precompute_from_witness(preparePk, witnessWtns, vcSize),
    );
    return {
      proof: new Uint8Array(result.proof),
      instance: new Uint8Array(result.instance),
      witness: new Uint8Array(result.witness),
    };
  }

  async precomputeShowFromWitness(
    showPk: Uint8Array,
    witnessWtns: Uint8Array,
  ): Promise<PrecomputeState> {
    const wasm = this.getWasm();
    const result = this.guard(() =>
      wasm.precompute_show_from_witness(showPk, witnessWtns),
    );
    return {
      proof: new Uint8Array(result.proof),
      instance: new Uint8Array(result.instance),
      witness: new Uint8Array(result.witness),
    };
  }

  async present(
    preparePk: Uint8Array,
    prepareInstance: Uint8Array,
    prepareWitness: Uint8Array,
    showPk: Uint8Array,
    showInstance: Uint8Array,
    showWitness: Uint8Array,
  ): Promise<PresentationProof> {
    const wasm = this.getWasm();
    const result = this.guard(() =>
      wasm.present(
        preparePk,
        prepareInstance,
        prepareWitness,
        showPk,
        showInstance,
        showWitness,
      ),
    );
    return {
      prepareProof: new Uint8Array(result.prepare_proof),
      prepareInstance: new Uint8Array(result.prepare_instance),
      showProof: new Uint8Array(result.show_proof),
      showInstance: new Uint8Array(result.show_instance),
    };
  }

  async verify(
    prepareProof: Uint8Array,
    prepareVk: Uint8Array,
    prepareInstance: Uint8Array,
    showProof: Uint8Array,
    showVk: Uint8Array,
    showInstance: Uint8Array,
  ): Promise<VerificationResult> {
    const wasm = this.getWasm();
    try {
      const result = this.guard(() =>
        wasm.verify(
          prepareProof,
          prepareVk,
          prepareInstance,
          showProof,
          showVk,
          showInstance,
        ),
      );
      return {
        valid: result.valid,
        preparePublicValues: result.prepare_public_values,
        showPublicValues: result.show_public_values,
        error: result.error ?? undefined,
      };
    } catch (error) {
      // Handle deserialization and verification errors from WASM
      const errorMessage = error instanceof Error ? error.message : String(error);
      return {
        valid: false,
        preparePublicValues: [],
        showPublicValues: [],
        error: errorMessage,
      };
    }
  }
}
