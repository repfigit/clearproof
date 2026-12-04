const path = require("path");

/**
 * @clearproof/circuits: Circom source for the clearproof pilot-transfer-v3 profile.
 * The legacy 16-signal profile was retired and is no longer packaged.
 *
 * Source only. This package contains no compiled WASM, proving keys or verification keys:
 * all current keys are development-only, and the production setup path is still an open
 * decision (docs/adr/0004 in the repository). Compile with circom and your own setup.
 *
 *   circom node_modules/@clearproof/circuits/circuits/pilot_compliance.circom \
 *     -l node_modules --r1cs --wasm
 */

const dir = path.join(__dirname, "circuits");

module.exports = {
  /** Directory containing the .circom sources (and MANIFEST.json with source hashes). */
  dir,
  /** Current pilot profile. Public signals are in this exact order. */
  pilot: {
    ...require("./pilot-profile.json"),
    main: path.join(dir, "pilot_compliance.circom"),
  },
  /** Circom include path to pass with -l, relative to the directory containing node_modules. */
  includePath: "node_modules",
};
