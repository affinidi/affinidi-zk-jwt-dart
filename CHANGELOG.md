# Change Log

All notable changes to this project will be documented in this file.
See [Conventional Commits](https://conventionalcommits.org) for commit guidelines.

## 2026-12-22

### Changes

---

Packages with breaking changes:

 - [`zk_jwt` - `v2.0.0`](#zk_jwt---v200)

Packages with other changes:

 - There are no other changes in this release.

---

#### `zk_jwt` - `v2.0.0`

 - **FEAT**: implement zk-jwt-dart protocol.
 - **BREAKING** **FIX**: verify zk-proofs fail-closed ([#2](https://github.com/affinidi/affinidi-zk-jwt-dart/issues/2)).

## 2.0.0

> Note: This release has breaking changes.

 - **FEAT**: implement zk-jwt-dart protocol.
 - **BREAKING** **FIX**: verify zk-proofs fail-closed ([#2](https://github.com/affinidi/affinidi-zk-jwt-dart/issues/2)).


## 2026-10-07

### Changes

---

Packages with breaking changes:

 - There are no breaking changes in this release.

Packages with other changes:

 - [`zk_jwt` - `v1.1.0`](#zk_jwt---v110)

---

#### `zk_jwt` - `v1.1.0`

 - **FEAT**: implement zk-jwt-dart protocol.

## 1.1.0

 - **FEAT**: implement zk-jwt-dart protocol.


## 2026-10-01

### Changes

---

Packages with breaking changes:

 - There are no breaking changes in this release.

Packages with other changes:

 - [`zk_jwt` - `v0.1.1`](#zk_jwt---v011)

---

#### `zk_jwt` - `v0.1.1`

 - **FEAT**: implement zk-jwt-dart protocol.

## 0.1.1

 - **FEAT**: implement zk-jwt-dart protocol.


## 0.1.0

 - **FEAT**: initial Dart-only release of `zk_jwt`.
 - **FEAT**: Poseidon hashing via prebuilt `affinidi-zkp-crypto-rs` binaries and
   Dart native-asset build hooks (no Rust required on consumer machines).
 - **FEAT**: issuer, holder, and verifier flows for Selective Disclosure JWTs
   with the ZK-friendly `poseidon-v1` digest algorithm.
