pragma circom 2.1.6;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

// Recomputes the ZK-JWT disclosure digest (matches `createDigestFromArray` in
// `lib/src/core.dart`: Poseidon([claimNameDigest, salt, value])) and proves
// that `value`, a claim whose digest the issuer signed in `_sd`, is at least
// a public `minThreshold`, without
// revealing `value` or `salt`. No proof exists when `value < minThreshold`.
//
// snarkjs lists public outputs before public inputs, so the public signals
// are [digest, claimNameDigestOut, minThreshold], the order SPEC section 7.6
// requires.
//
// Public outputs:
//   digest             - Poseidon([claimNameDigest, salt, value]); must equal
//                        the disclosure digest in the ZK-JWT `_sd` array.
//   claimNameDigestOut - claimNameDigest, exposed so the verifier can bind
//                        the proof to the claim name.
//
// Public inputs:
//   minThreshold - predicate parameter (e.g. minimum balance); the verifier
//                  must check it equals the value it asked for.
//
// Private inputs:
//   claimNameDigest - SHA-256(claimName) reduced into the BN254 field
//                     (see `hashClaimName` / `fieldReduce` in core.dart)
//   salt            - per-disclosure random salt, field-reduced
//   value           - the claim value, field-reduced
template ClaimThreshold(valueBits) {
    signal input claimNameDigest;
    signal input minThreshold;
    signal input salt;
    signal input value;

    signal output digest;
    signal output claimNameDigestOut;

    component hasher = Poseidon(3);
    hasher.inputs[0] <== claimNameDigest;
    hasher.inputs[1] <== salt;
    hasher.inputs[2] <== value;
    digest <== hasher.out;

    claimNameDigestOut <== claimNameDigest;

    component gte = GreaterEqThan(valueBits);
    gte.in[0] <== value;
    gte.in[1] <== minThreshold;
    gte.out === 1;
}

// 64 bits comfortably covers realistic claim values (ages, balances, dates)
// while keeping the comparator circuit small.
component main { public [minThreshold] } = ClaimThreshold(64);
