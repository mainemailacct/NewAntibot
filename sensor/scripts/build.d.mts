export interface BuildOptions {
  outDir?: string;
  seed?: number;
  obfuscate?: boolean;
  variants?: number;
  jobs?: number;
}
export interface Manifest {
  buildId: string;
  file: string;
  sri: string;
  schemaVersion: number;
  createdAt: string;
  variants?: { id: number; file: string; sri: string }[];
  beacon: { file: string; sri: string };
  challenge: { file: string; sri: string; worker: string; workerSri: string };
}
export function build(opts?: BuildOptions): Promise<{
  manifest: Manifest;
  path: string;
  raw: number;
  gzip: number;
  beaconPath: string;
  beaconRaw: number;
  beaconGzip: number;
  challengePath: string;
  challengeRaw: number;
  challengeGzip: number;
  workerPath: string;
  workerRaw: number;
  workerGzip: number;
  wasmBytes: number;
  variantPaths: string[];
  variantMaxRaw: number;
  variantMaxGzip: number;
  variantMinRaw: number;
  timings: Record<string, number>;
}>;
