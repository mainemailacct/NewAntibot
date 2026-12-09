import type { SensorPayload } from "../types.js";
import { canonical } from "./canon.js";
import { renameKeys } from "./rename.js";
import { sha256 } from "./sha256.js";
import { b64url, runVm, vmInput } from "./vm.js";
import { utf8 } from "../util.js";

/** Variant constants injected by the build (esbuild `define`): id, field-name seed, encoded VM program, opcode decode table. */
export interface VariantData {
  i: number;
  s: number;
  p: number[];
  d: number[];
}
declare const __AB_V__: VariantData | undefined;

/** The variant baked into this bundle, or null for the plain (M2) bundle. */
export const variant: VariantData | null = typeof __AB_V__ !== "undefined" ? __AB_V__ : null;

/** `vm.tok` for a payload (without its `vm` member) and a ticket id: first 22 chars of base64url of the 16 VM output bytes. */
export function vmToken(payload: unknown, tid: string, prog: ArrayLike<number>, decode?: ArrayLike<number>): string | null {
  const out = runVm(prog, vmInput(sha256(utf8(canonical(payload))), tid), decode);
  return out ? b64url(out).slice(0, 22) : null;
}

/**
 * Wire form of a payload for this bundle's variant: adds `vm {var, tok}` computed over the canonical payload and renames every key by the
 * variant's field map. Identity for a bundle without variant data. `v` can be injected for tests.
 */
export function applyVariant(payload: SensorPayload, tid: string | null, v: VariantData | null = variant): SensorPayload {
  if (!v) return payload;
  const tok = vmToken(payload, tid ?? "", v.p, v.d);
  const withVm = tok ? { ...payload, vm: { var: v.i, tok } } : { ...payload };
  return renameKeys(withVm, v.s) as SensorPayload;
}
