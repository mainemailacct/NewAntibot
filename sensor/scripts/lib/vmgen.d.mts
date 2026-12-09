export const OP: Record<string, number>;
export const OPS: number;
export const IMMEDIATES: number[];
export interface Rng { next(): number; int(n: number): number; u32(): number; pick<T>(a: T[]): T }
export function makeRng(seed: number): Rng;
export function shufflePerm(rng: Rng): { perm: number[]; decode: number[] };
export function encodeProgram(prog: number[], perm: number[]): number[];
export function genRandomProgram(rng: Rng): number[];
export function genVariantProgram(rng: Rng, memLen?: number): number[];
