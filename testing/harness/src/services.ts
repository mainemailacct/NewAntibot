import type { HarnessServices } from "./types.js";

/**
 * Services of the running matrix (Web Bot Auth key directories, API endpoint for the credential profiles). The runner
 * sets them before it probes the profiles; profile probes and runners read them. One matrix per process.
 */
let current: HarnessServices = {};

export const setServices = (s: HarnessServices): void => {
  current = s;
};
export const getServices = (): HarnessServices => current;
