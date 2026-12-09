import root from "../eslint.config.js";

// The AssemblyScript kernels (wasm/) are compiled by asc, not by tsc/eslint.
export default [...root, { ignores: ["wasm/**"] }];
