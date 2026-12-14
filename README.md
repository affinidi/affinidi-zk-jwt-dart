# Affinidi ZK-JWT

The Affinidi ZK-JWT package provides a Dart SDK for **ZK-JWT**, a Selective Disclosure JWT format that replaces SHA-256 with the ZK-friendly **Poseidon hash**. This makes disclosure digests directly usable as inputs to zero-knowledge proof circuits, so a holder can prove properties about a claim (e.g. *balance ≥ 1000*) without revealing the claim value itself, while still supporting classic SD-JWT-style selective disclosure.

> **⚠️ IMPORTANT SECURITY AND PRIVACY NOTE:**
> This package is a cryptographic tool and does not process personal data outside of the structured data defined by the user. When integrated into a broader system that handles personally identifiable information (PII), users are solely responsible for ensuring that the entire use case complies with all applicable privacy laws and data protection obligations (e.g., GDPR).

**Specification:**
Before integrating, we encourage you to read the **[ZK-JWT Specification](doc/SPEC.md)**. It documents the credential format, the `poseidon-v1` digest algorithm, the presentation protocol, and the zero-knowledge proof extension in detail.

## Table of Contents

- [Core Concepts](#core-concepts)
- [ZK-JWT Workflow Overview](#zk-jwt-workflow-overview)
- [Supported Crypto](#supported-crypto)
- [Disclosure & Digest Format](#disclosure--digest-format)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Migrating from 1.x to 2.0](#migrating-from-1x-to-20)
- [Testing & Native Symbols](#testing--native-symbols)
- [Support & Feedback](#support--feedback)
- [Contributing](#contributing)

## Core Concepts

ZK-JWT extends the SD-JWT (Selective Disclosure JWT) model with a ZKP-friendly digest algorithm.

- **Selective Disclosure JWT (SD-JWT):** A JWT whose claims are individually hidden behind digests in a `_sd` array; the holder discloses only the claims (and their salts) a verifier needs to see.
- **Poseidon Hash:** A permutation-based hash function optimized for algebraic circuit mathematics, used here instead of SHA-256 so digests can be recomputed cheaply inside a Circom/Groth16 circuit.
- **Disclosure:** A base64url-encoded `[salt, claimName, claimValue]` array (or `[salt, claimValue]` for array elements). Its Poseidon digest is what appears in `_sd`.
- **Zero-Knowledge Proof (zk-proof):** An optional, additional proof attached to a presentation. It shows that a circuit ran on a claim whose digest the issuer signed in `_sd`, without revealing the claim value. The verifier checks the proof's public signals to learn what it states (e.g. that a threshold is met).

## ZK-JWT Workflow Overview

The lifecycle of a ZK-JWT credential involves three roles:

1. **Issuer Flow (`createZKJWT`):** The issuer processes the payload's claims into Poseidon-hashed disclosures, builds the `_sd` array and `poseidon-v1`-tagged JWT payload, and signs it with a caller-supplied signing function.
2. **Holder Flow (`createPresentation` / `extractDisclosedClaims`):** The holder selects which disclosures to reveal for a given verifier, optionally attaches zero-knowledge proofs, and produces the presentation string.
3. **Verifier Flow (`verifyPresentation`):** The verifier checks the issuer JWT's `alg`, signature, `exp`, `nbf` and `aud`, validates every disclosed digest against `_sd`, verifies every attached zk-proof against a verification key from its own allowlist (rejecting the presentation if it cannot), and returns the recovered claims.

## Supported Crypto

- **Hash:** **Poseidon**, computed over the BN254 scalar field.
- **Crypto Engine:** Poseidon hashing is performed via a **Rust Foreign Function Interface (FFI)** bridge (`affinidi-zkp-crypto-rs`), the same native engine used by [`affinidi-vc-zkp-dart`](https://github.com/affinidi/affinidi-vc-zkp-dart). This ensures optimal performance, memory safety, and reliable integration into Dart/Flutter applications.
- **JWT signing:** Left to the caller via `SignFunction` / `VerifyFunction` callbacks. `createZKJWT` writes the `alg` you pass (default `ES256`) to the JWT header, and `verifyPresentation` accepts `ES256`, `EdDSA` and `Ed25519` unless you pass your own `allowedAlgorithms`.

## Disclosure & Digest Format

Every claim disclosure is hashed deterministically so digests are stable across languages and runtimes:

`digest = Poseidon([claimNameDigest, salt, value])`

Where:

| Component | Description |
| :--- | :--- |
| `claimNameDigest` | SHA-256(`claimName`), used to bind the digest to a specific claim name. |
| `salt` | Random per-disclosure salt (base64url), converted to a field element. |
| `value` | The claim value, converted to a field element (numbers/booleans map directly; strings and structured values are SHA-256 hashed). |

The resulting decimal-string digest is what appears in the JWT payload's `_sd` array, and is exactly what a Circom circuit recomputes to validate a disclosure or zero-knowledge predicate.

## Requirements

- Dart SDK version `^3.10.0` (required for native-asset build hooks).

## Installation

Add the package to your `pubspec.yaml` file:

```yaml
dependencies:
  zk_jwt: ^<version_number>
```

Then run the command below to install the package:

```bash
dart pub get
```

## Usage

### 1. Issuer: Create a ZK-JWT Credential

```dart
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:zk_jwt/zk_jwt.dart';

Future<Uint8List> signJwt(String data) async {
  // Replace with a real signer that uses the `algorithm` passed below.
  return Uint8List.fromList(sha256.convert(utf8.encode(data)).bytes);
}

final payload = <String, dynamic>{
  'iss': 'https://example.com/issuer',
  'given_name': 'John',
  'family_name': 'Doe',
  'email': 'john.doe@example.com',
};

// `algorithm` is written to the JWT header `alg`; it must match the
// algorithm signJwt actually uses. The default is 'ES256'.
final issued = await createZKJWT(payload, signJwt, algorithm: 'EdDSA');
final zkJwt = issued['zkJwt'] as String; // '<jwt>~<disclosure1>~<disclosure2>~...'
```

### 2. Holder: Create a Presentation

The holder discloses only the claims a specific verifier needs.

```dart
final presentation = await createPresentation(zkJwt, <String>[
  'given_name',
  'email',
]);
```

Zero-knowledge proofs can be attached alongside disclosures:

```dart
final presentationWithProof = await createPresentation(
  zkJwt,
  <String>[], // no plain disclosures
  <Map<String, dynamic>>[
    <String, dynamic>{
      'proof': proof,
      'publicSignals': publicSignals, // [digest, claimNameDigest, ...]
      'verificationKeyRefernce': 'vkey-balance-threshold',
      'claimName': 'balance',
    },
  ],
);
```

### 3. Verifier: Verify a Presentation

`verifyJwt` must check the issuer's signature with the issuer's public key
and an algorithm it pins itself, not the one named in the token header.
Never accept a token just because it has three parts.

```dart
Future<bool> verifyJwt(String jwt) =>
    myJwsVerifier.verify(jwt, issuerPublicKey, algorithm: 'EdDSA');

final result = await verifyPresentation(presentation, verifyJwt);

if (result['valid'] == true) {
  final claims = result['claims'] as Map<String, dynamic>;
  print(claims['given_name']); // John
}
```

Zero-knowledge proofs are verified fail-closed. A presentation that carries
zk-proofs is rejected unless you supply `pullVkeyFunction`, `verifyZkproof` and
`trustedVkeys`, and every proof verifies. A presentation with more than
`maxZkproofs` proofs (default 16), or with the same proof attached twice, is
rejected before any key is pulled:

```dart
final result = await verifyPresentation(
  presentation,
  verifyJwt,
  // Claim name -> verification-key references this verifier accepts for it.
  trustedVkeys: <String, Set<String>>{
    'balance': <String>{'vkey-balance-threshold'},
  },
  // Resolve references only from a registry you control, never from a
  // holder-supplied path or URL.
  pullVkeyFunction: (reference) async => myVkeyRegistry[reference]!,
  verifyZkproof: (vkey, publicSignals, proof) async =>
      myGroth16Verifier.verify(vkey, publicSignals, proof),
);

if (result['valid'] == true) {
  final zkproofs = (result['zkproofs'] as List<dynamic>? ?? <dynamic>[])
      .cast<Map<String, dynamic>>();
  final balanceProof = zkproofs
      .where((zkproof) => zkproof['claimName'] == 'balance')
      .firstOrNull;
  final signals = (balanceProof?['publicSignals'] as List<dynamic>?)
      ?.map((signal) => signal.toString())
      .toList();
  // example/circuits/ClaimThreshold.circom has the public signals
  // [digest, claimNameDigest, minThreshold] and has no proof when the
  // balance is below minThreshold, so check the threshold is the one you
  // asked for.
  final balanceAtLeast1000 =
      signals != null && signals.length == 3 && signals[2] == '1000';
}
```

A verified proof only shows that its circuit ran on a claim whose digest the
issuer signed in `_sd`. That claim is usually not disclosed, so it is not in
`claims`.
`zkproofsValidatedAgainstVkey` does not tell you which claims were proved or
what was proved: the holder picks the claims and the circuit's public inputs,
such as the threshold. For every claim you require, find its proof in
`result['zkproofs']` and check its public signals against your own policy.

Before calling `verifyJwt`, the verifier checks the issuer JWT header `alg`.
It must be in `allowedAlgorithms`, which defaults to
`defaultAllowedAlgorithms` (`ES256`, `EdDSA` and `Ed25519`). `none` is
always rejected. Pass exactly the algorithm your issuer uses. The header
`typ` must be `zk+jwt` (`zkJwtType`, which `createZKJWT` always writes), and
a header with `crit` is rejected.

After the signature check it rejects a JWT whose `exp` has passed or whose
`nbf` is still in the future. The verifier reads `exp`, `nbf` and `aud` from
the plain payload only, so `createZKJWT` always keeps the top-level `iss`,
`aud`, `exp` and `nbf` out of `_sd` (`plainPayloadClaims`). The verifier
does not compare `iss`; check it yourself when you pick the issuer key.
Credentials issued by 1.x with selective disclosure carry these claims in
`_sd`, and they need to be re-issued with 2.x. A presentation that discloses
one is rejected, but a holder can leave it out: `requireExpiration: true`
then refuses every such credential, expired or not, and a future `nbf` left
out this way is not enforced at all. These options are available:

- `requireExpiration: true` also rejects a JWT that has no `exp` in the plain
  payload. Without it, a credential issued without `exp` never expires.
  `createZKJWT` adds `exp` only if you put it in the payload.
- `expectedAudience` rejects a JWT whose `aud` does not contain the given
  value, or that has no `aud`. Without it, a JWT that has `aud` is rejected,
  as RFC 7519 section 4.1.3 requires; a JWT without `aud` is accepted.

`clockSkew` widens the `exp` and `nbf` bounds and must not be negative.

```dart
final result = await verifyPresentation(
  presentation,
  verifyJwt,
  allowedAlgorithms: {'EdDSA'},
  requireExpiration: true,
  expectedAudience: 'https://verifier.example',
  clockSkew: const Duration(seconds: 30),
);
```

A presentation is not signed by the holder, so it can still be replayed to the
same audience until it expires. Use a nonce or holder binding in your protocol
when that matters.

## Migrating from 1.x to 2.0

2.0 includes important improvements, and all users are strongly encouraged
to upgrade. `verifyPresentation` now verifies every attached zk-proof and
checks the issuer JWT's `alg`, `exp` and `nbf`, so some verifiers and some
credentials that worked with 1.x need changes. Function signatures are compatible: every new option is an optional
named parameter.

| What changed | 1.x | 2.0 | What to do |
|---|---|---|---|
| zk-proof verification | A presentation with zk-proofs could be `valid` without the proofs being verified | Rejected unless `pullVkeyFunction`, `verifyZkproof` and `trustedVkeys` are all passed and every proof verifies | Pass all three when you accept presentations with zk-proofs |
| Verification key reference | `trustedVkeys` was optional; without it, the holder's `verificationKeyRefernce` was used as given | Accepted only if `trustedVkeys` lists that exact reference for the claim | List the references you accept for each claim |
| Issuer JWT `alg` | Not checked by the verifier | `ES256`, `EdDSA` or `Ed25519` by default; `none` always rejected | If your issuer uses another algorithm, pass `allowedAlgorithms` |
| Issuer JWT `typ` and `crit` | Not checked | `typ` must be `zk+jwt`; a `crit` header is rejected | Nothing for credentials from `createZKJWT`, which always writes `typ: zk+jwt` |
| Number of zk-proofs | Unlimited, duplicates verified again | At most `maxZkproofs` (default 16); a duplicate proof is rejected | Pass `maxZkproofs` if a presentation legitimately needs more |
| Issuer JWT header | `createZKJWT` always wrote `ES256` | Writes the `algorithm` you pass (default `ES256`) | Pass the algorithm your `signFunction` actually uses |
| 1.x credentials signed with another algorithm | Header said `ES256`; the verifier did not check it | Rejected if `ES256` is not in `allowedAlgorithms` | Add `'ES256'` to `allowedAlgorithms` until they are re-issued, and keep `verifyJwt` pinned to the real algorithm |
| `aud` | Checked only when `expectedAudience` was passed | A JWT with `aud` is rejected unless `expectedAudience` is passed and `aud` contains it (RFC 7519 section 4.1.3) | Pass `expectedAudience` if your credentials carry `aud` |
| `exp` and `nbf` | Not checked | Enforced from the plain payload; `requireExpiration` and `clockSkew` are available | Nothing, unless you want `requireExpiration` or a clock skew |
| `iss`, `aud`, `exp`, `nbf` when issuing | Put in `_sd` with selective disclosure | Always kept in the plain payload (`plainPayloadClaims`) | Nothing |
| Credentials issued by 1.x with these claims in `_sd` | Accepted; the claims were not enforced | A presentation that discloses one is rejected; one that leaves it out is accepted, but `requireExpiration` refuses it and a future `nbf` is not enforced | Re-issue them with 2.x |
| Exceptions from your callbacks | Thrown to the caller, or copied into `error` | `valid: false` with a fixed `error` message | Log the exception inside your own callback if you need it |

### Verifier: before and after

1.x, with zk-proofs:

```dart
// 1.x: without pullVkeyFunction and verifyZkproof, proofs were not
// checked but the result could still be valid.
final result = await verifyPresentation(presentation, verifyJwt);
```

2.0:

```dart
final result = await verifyPresentation(
  presentation,
  verifyJwt,
  allowedAlgorithms: {'EdDSA'}, // the algorithm your issuer signs with
  trustedVkeys: <String, Set<String>>{
    'balance': <String>{'vkey-balance-threshold'},
  },
  pullVkeyFunction: (reference) async => myVkeyRegistry[reference]!,
  verifyZkproof: (vkey, publicSignals, proof) async =>
      myGroth16Verifier.verify(vkey, publicSignals, proof),
);
```

Then check each required proof's public signals against your policy, as shown
in [Verifier: Verify a Presentation](#3-verifier-verify-a-presentation).

### Issuer: before and after

1.x:

```dart
// The header always said ES256, whatever signFunction used.
final issued = await createZKJWT(payload, signFunction);
```

2.0:

```dart
final issued = await createZKJWT(payload, signFunction, algorithm: 'EdDSA');
```

### Re-issuing 1.x credentials

Credentials issued by 1.x with selective disclosure on carry `iss`, `aud`,
`exp` and `nbf` (when present) in `_sd`, where 2.0 does not enforce them.
Issue them again with 2.x so these claims are in the plain payload. A 1.x
credential issued with `selectiveDisclosure: false`, or without these claims,
does not need re-issuing for that reason.

Every 1.x credential has `alg: ES256` in its header, whatever algorithm
`signFunction` actually used. A verifier that allows only its issuer's real
algorithm (for example `EdDSA`) rejects all of them with
`JWT alg "ES256" is not allowed`. Until those credentials are re-issued, add
`'ES256'` to `allowedAlgorithms`, and keep `verifyJwt` checking the signature
with the issuer's key and the algorithm it actually uses, never the header.
Remove `'ES256'` once the 1.x credentials are gone.

## Testing & Native Symbols

This project includes two test suites:

- **Unit tests:** Pure-Dart tests for encoding, field-element conversion, and the verifier checks (signature, registered claims, zk-proof fail-closed rules), using stub callbacks.
- **Integration tests:** Exercise the real Rust Poseidon FFI bridge end to end (hashing, full issuer → holder → verifier flow with HS256 signatures, and a zk-proof bound to a real issued digest with only the Groth16 step stubbed).

Run unit tests:
```bash
dart test
```

Run all tests (unit + integration):
```bash
dart test --run-skipped
```

Run with coverage:
```bash
dart run coverage:test_with_coverage -- --run-skipped
```

**Debugging Native Crashes:** If your application crashes within the native Rust code, download the necessary debug symbols for your specific build triple:

```bash
./tool/download_prebuild_symbols.sh --output-dir ./.native-symbols
```

See [`doc/native_build_and_hooks.md`](doc/native_build_and_hooks.md) for details on how the native library is resolved, verified, and bundled by `hook/build.dart`.


## Support & Feedback

If you encounter any technical issues or have suggestions regarding the specification or implementation, please don't hesitate to contact us using [this link](https://share.hsforms.com/1i-4HKZRXSsmENzXtPdIG4g8oa2v).

### Reporting Technical Issues
For issues with the codebase, please open a detailed issue on GitHub. Include a title, clear description, and, ideally, an executable code sample demonstrating the failure.

## Contributing

Want to contribute?

Please review our [CONTRIBUTING](CONTRIBUTING.md) guidelines. We welcome contributions to improving the ZK-JWT specification and tooling.
