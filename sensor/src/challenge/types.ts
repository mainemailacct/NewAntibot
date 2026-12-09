/** Data block of the PoW page (edge/internal/challenge.PowBoot). */
export interface PowBoot {
  t: string;
  alg: string;
  bits: number;
  seed: string;
  from?: string;
  v: string;
  w: string;
  wsri: string;
}

/** Data block of the puzzle page (edge/internal/challenge.PuzzleBoot). */
export interface PuzzleBoot {
  t: string;
  v: string;
  img: string;
  piece: string;
  w: number;
  h: number;
  pw: number;
  py: number;
  max: number;
  alt: string;
  hp: string;
}
