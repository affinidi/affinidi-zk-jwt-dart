/// ZK-JWT issuer: creates Selective Disclosure JWT credentials with Poseidon
/// digests.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'core.dart';
import 'hash.dart';

/// Top-level claims [createZKJWT] keeps in the plain payload, never in `_sd`.
///
/// The verifier checks `aud`, `exp` and `nbf`. It does not compare `iss`:
/// callers read it to pick the issuer key and must check it themselves.
const plainPayloadClaims = <String>{'iss', 'aud', 'exp', 'nbf'};

/// The JWT header `typ` [createZKJWT] writes and the verifier requires.
const zkJwtType = 'zk+jwt';

/// Signs the `header.payload` portion of a JWT and returns the raw signature
/// bytes.
typedef SignFunction = Future<Uint8List> Function(String data);

/// Creates a ZK-JWT credential from [payload].
///
/// [signFunction] signs the encoded `header.payload` string with the JWS
/// [algorithm] (default `ES256`), which is written to the header `alg`. When
/// [selectiveDisclosure] is `true` (default) each claim is replaced by a
/// Poseidon digest in the `_sd` array and returned as a disclosure, except
/// the top-level [plainPayloadClaims], which always stay in the plain
/// payload so the verifier can enforce them.
///
/// Returns a map with `zkJwt` (the combined credential string), `disclosures`
/// (the list of disclosures), and `payload` (the signed JWT payload).
///
/// Throws an [ArgumentError] when [algorithm] is empty or `none`.
Future<Map<String, dynamic>> createZKJWT(
  Map<String, dynamic> payload,
  SignFunction signFunction, {
  bool selectiveDisclosure = true,
  String algorithm = 'ES256',
}) async {
  if (algorithm.isEmpty || algorithm.toLowerCase() == 'none') {
    throw ArgumentError.value(algorithm, 'algorithm', 'must name a JWS alg');
  }

  final plainClaims = <String, dynamic>{
    for (final entry in payload.entries)
      if (plainPayloadClaims.contains(entry.key)) entry.key: entry.value,
  };
  final disclosableClaims = <String, dynamic>{
    for (final entry in payload.entries)
      if (!plainPayloadClaims.contains(entry.key)) entry.key: entry.value,
  };

  final processed = await processClaims(disclosableClaims, <String, dynamic>{
    'selectiveDisclosure': selectiveDisclosure,
    'disclosures': <String>[],
  });

  final jwtPayload = <String, dynamic>{
    ...plainClaims,
    ...processed['claims'] as Map<String, dynamic>,
    '_sd': processed['_sd'] as List<String>,
    '_sd_alg': 'poseidon-v1',
  };

  final header = <String, String>{'alg': algorithm, 'typ': zkJwtType};

  final encodedHeader = base64urlEncode(
    Uint8List.fromList(utf8.encode(jsonEncode(header))),
  );
  final encodedPayload = base64urlEncode(
    Uint8List.fromList(utf8.encode(jsonEncode(jwtPayload))),
  );

  final signature = await signFunction('$encodedHeader.$encodedPayload');
  final encodedSignature = base64urlEncode(signature);

  final issuerSignedJWT = '$encodedHeader.$encodedPayload.$encodedSignature';

  final allDisclosures = processed['disclosures'] as List<String>;
  final zkJwt = <String>[issuerSignedJWT, ...allDisclosures].join('~');

  return <String, dynamic>{
    'zkJwt': zkJwt,
    'disclosures': allDisclosures,
    'payload': jwtPayload,
  };
}
