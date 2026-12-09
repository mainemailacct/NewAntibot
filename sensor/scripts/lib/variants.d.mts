export function schemaPaths(): string[];
export function makeVariant(id: number, extra?: string[]): Promise<{
  file: { id: number; seed: number; map: Record<string, string>; program: number[]; perm: number[] };
  data: { i: number; s: number; p: number[]; d: number[] };
}>;
