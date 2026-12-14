import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:test/test.dart';
import 'package:zk_jwt/zk_jwt.dart';

// Real HS256 signatures with a test key, so the issuer and verifier
// callbacks are not stubs.
const _algorithm = 'HS256';
final _issuerKey = utf8.encode('zk-jwt integration test key');

Future<Uint8List> _sign(String data) async => Uint8List.fromList(
  Hmac(sha256, _issuerKey).convert(utf8.encode(data)).bytes,
);

Future<bool> _verifySignature(String jwt) async {
  final parts = jwt.split('.');
  if (parts.length != 3) return false;
  final expected = base64urlEncode(await _sign('${parts[0]}.${parts[1]}'));
  return parts[2] == expected;
}

Future<Map<String, dynamic>> _issue(
  Map<String, dynamic> payload, {
  bool selectiveDisclosure = true,
}) => createZKJWT(
  payload,
  _sign,
  algorithm: _algorithm,
  selectiveDisclosure: selectiveDisclosure,
);

Future<Map<String, dynamic>> _verify(String presentation, {DateTime? now}) =>
    verifyPresentation(
      presentation,
      _verifySignature,
      allowedAlgorithms: const <String>{_algorithm},
      now: now,
    );

String _b64Json(Object value) =>
    base64urlEncode(Uint8List.fromList(utf8.encode(jsonEncode(value))));

/// Signs a JWT whose `_sd` holds the digests of [disclosures], the way 1.x
/// issued credentials, and returns `jwt~disclosure~...`.
Future<String> _presentRaw(List<String> disclosures) async {
  final header = _b64Json(<String, dynamic>{
    'alg': _algorithm,
    'typ': zkJwtType,
  });
  final payload = _b64Json(<String, dynamic>{
    '_sd': <String>[for (final d in disclosures) await createDigest(d)],
    '_sd_alg': 'poseidon-v1',
  });
  final signature = base64urlEncode(await _sign('$header.$payload'));
  return <String>['$header.$payload.$signature', ...disclosures].join('~');
}

void main() {
  group('Rust bridge integration', tags: 'integration', () {
    late RustEddsaHelperFfi crypto;

    setUpAll(() {
      // Requires the bundled Rust dynamic library (native assets / hooks).
      crypto = RustEddsaHelperFfi();
    });

    test('poseidon field-element hash is deterministic', () async {
      final a = await crypto.poseidonHashFieldElements(<String>['1', '2', '3']);
      final b = await crypto.poseidonHashFieldElements(<String>['1', '2', '3']);

      expect(a, equals(b));
      expect(BigInt.tryParse(a), isNotNull);
    });

    test('poseidon bit hash is deterministic', () async {
      final a = await crypto.poseidonHashBits(<int>[1, 0, 1, 1]);
      final b = await crypto.poseidonHashBits(<int>[1, 0, 1, 1]);

      expect(a, equals(b));
      expect(BigInt.tryParse(a), isNotNull);
    });

    test('poseidonHashFieldElements rejects empty input', () {
      expect(
        () => crypto.poseidonHashFieldElements(<String>[]),
        throwsArgumentError,
      );
    });

    test('poseidonHashBits rejects non-binary values', () {
      expect(
        () => crypto.poseidonHashBits(<int>[0, 2, 1]),
        throwsArgumentError,
      );
    });

    test('poseidonHash produces a stable base64url digest', () async {
      final digest = await poseidonHash('sample-disclosure');
      expect(digest, equals(await poseidonHash('sample-disclosure')));
      expect(base64urlDecode(digest).length, equals(32));
    });

    test('createDigest is stable for identical disclosures', () async {
      final salt = generateSalt();
      final disclosure = createDisclosure(salt, 'age', 28);

      expect(
        await createDigest(disclosure),
        equals(await createDigest(disclosure)),
      );
    });

    test(
      'full issuer -> holder -> verifier flow discloses chosen claims',
      () async {
        final payload = <String, dynamic>{
          'iss': 'https://example.com/issuer',
          'given_name': 'John',
          'family_name': 'Doe',
          'email': 'john.doe@example.com',
        };

        final issued = await _issue(payload);
        final zkJwt = issued['zkJwt'] as String;
        expect(issued['disclosures'], isNotEmpty);

        final presentation = await createPresentation(zkJwt, <String>[
          'given_name',
          'email',
        ]);

        final result = await _verify(presentation);

        expect(result['valid'], isTrue);
        final claims = result['claims'] as Map<String, dynamic>;
        expect(claims['given_name'], equals('John'));
        expect(claims['email'], equals('john.doe@example.com'));
        expect(claims.containsKey('family_name'), isFalse);
      },
    );

    test('nested claims are disclosed by dotted path', () async {
      final payload = <String, dynamic>{
        'name': 'John Doe',
        'address': <String, dynamic>{
          'street': '123 Main St',
          'city': 'Anytown',
        },
      };

      final issued = await _issue(payload);
      final presentation = await createPresentation(
        issued['zkJwt'] as String,
        <String>['name', 'address.street'],
      );
      final result = await _verify(presentation);

      expect(result['valid'], isTrue);
      final claims = result['claims'] as Map<String, dynamic>;
      expect(claims['name'], equals('John Doe'));
      expect(
        (claims['address'] as Map<String, dynamic>)['street'],
        equals('123 Main St'),
      );
    });

    test('extractDisclosedClaims returns the disclosed subset', () async {
      final issued = await _issue(<String, dynamic>{
        'name': 'John Doe',
        'email': 'john@example.com',
      });
      final presentation = await createPresentation(
        issued['zkJwt'] as String,
        <String>['name'],
      );

      final claims = await extractDisclosedClaims(presentation);
      expect(claims['name'], equals('John Doe'));
    });

    test('verifier rejects an unsupported hash algorithm', () async {
      final payload = base64Url
          .encode(
            utf8.encode(jsonEncode(<String, dynamic>{'_sd_alg': 'sha-256'})),
          )
          .replaceAll('=', '');
      final header = base64Url
          .encode(utf8.encode(jsonEncode(<String, dynamic>{'alg': 'ES256'})))
          .replaceAll('=', '');
      final bogus = '$header.$payload.sig';

      final result = await _verify(bogus);
      expect(result['valid'], isFalse);
      expect(result['error'], contains('poseidon-v1'));
    });

    test('arrays of objects are individually disclosed with digests', () async {
      final payload = <String, dynamic>{
        'items': <Map<String, dynamic>>[
          <String, dynamic>{'id': 1},
          <String, dynamic>{'id': 2},
        ],
      };

      final issued = await _issue(payload);
      expect(issued['disclosures'], hasLength(2));
      final claims = issued['payload'] as Map<String, dynamic>;
      expect(claims['items_sd'], hasLength(2));
    });

    test(
      'non-selective disclosure keeps claims in the plain payload',
      () async {
        final issued = await _issue(<String, dynamic>{
          'name': 'John Doe',
        }, selectiveDisclosure: false);

        expect(issued['disclosures'], isEmpty);
        final payload = issued['payload'] as Map<String, dynamic>;
        expect(payload['name'], equals('John Doe'));
        expect(payload['_sd'], isEmpty);
      },
    );

    test('createDigestFromArray rejects wrong-sized input', () {
      expect(
        () => createDigestFromArray(<dynamic>['only-one']),
        throwsArgumentError,
      );
    });

    test('createPresentation rejects a malformed JWT', () async {
      expect(
        () => createPresentation('not-a-jwt', <String>[]),
        throwsFormatException,
      );
    });

    test('verifier rejects an empty presentation', () async {
      final result = await _verify('   ');
      expect(result['valid'], isFalse);
      expect(result['error'], contains('empty presentation'));
    });

    test('verifier rejects an invalid JWT structure', () async {
      final result = await _verify('not-a-jwt');
      expect(result['valid'], isFalse);
      expect(result['error'], contains('Invalid JWT format'));
    });

    test(
      'verifier enforces an expired exp from a default-issued token',
      () async {
        final now = DateTime.utc(2026, 1, 1);
        final issued = await _issue(<String, dynamic>{
          'name': 'John Doe',
          'exp': now.millisecondsSinceEpoch ~/ 1000 - 1,
        });
        final payload = issued['payload'] as Map<String, dynamic>;
        expect(payload.containsKey('name'), isFalse);
        expect(payload.containsKey('exp'), isTrue);

        final presentation = await createPresentation(
          issued['zkJwt'] as String,
          <String>['name'],
        );
        final result = await _verify(presentation, now: now);
        expect(result['valid'], isFalse);
        expect(result['error'], 'JWT has expired');
      },
    );

    test('verifier enforces aud and exp from a default-issued token', () async {
      final now = DateTime.utc(2026, 1, 1);
      final issued = await _issue(<String, dynamic>{
        'name': 'John Doe',
        'aud': 'verifier-a',
        'exp': now.millisecondsSinceEpoch ~/ 1000 + 60,
      });
      final presentation = await createPresentation(
        issued['zkJwt'] as String,
        <String>['name'],
      );

      Future<Map<String, dynamic>> verifyFor(String audience) =>
          verifyPresentation(
            presentation,
            _verifySignature,
            allowedAlgorithms: const <String>{_algorithm},
            expectedAudience: audience,
            requireExpiration: true,
            now: now,
          );

      final accepted = await verifyFor('verifier-a');
      expect(accepted['valid'], isTrue, reason: '${accepted['error']}');
      expect(accepted['claims'], containsPair('name', 'John Doe'));

      final rejected = await verifyFor('verifier-b');
      expect(rejected['valid'], isFalse);
      expect(rejected['error'], 'JWT audience does not match');
    });

    test('verifier rejects a disclosure the issuer did not sign', () async {
      final issued = await _issue(<String, dynamic>{'name': 'John Doe'});
      final presentation = await createPresentation(
        issued['zkJwt'] as String,
        <String>['name'],
      );
      final forged = createDisclosure(generateSalt(), 'admin', true);
      final result = await _verify('$presentation~$forged');
      expect(result['valid'], isFalse);
      expect(result['error'], contains('Disclosure digest not found in _sd'));
    });

    test('verifier rejects a tampered payload', () async {
      final issued = await _issue(<String, dynamic>{'name': 'John Doe'});
      final parts = (issued['zkJwt'] as String).split('~').first.split('.');
      final forgedPayload = base64urlEncode(
        Uint8List.fromList(
          utf8.encode(
            jsonEncode(<String, dynamic>{
              ...issued['payload'] as Map<String, dynamic>,
              'iss': 'attacker',
            }),
          ),
        ),
      );
      final result = await _verify('${parts[0]}.$forgedPayload.${parts[2]}');
      expect(result['valid'], isFalse);
      expect(result['error'], contains('signature verification failed'));
    });

    test('verifier rejects disclosed exp, nbf, aud and iss', () async {
      final now = DateTime.utc(2026, 1, 1);
      final nowSeconds = now.millisecondsSinceEpoch ~/ 1000;
      final disclosed = <String, Object>{
        'exp': nowSeconds - 3600,
        'nbf': nowSeconds + 3600,
        'aud': 'verifier-a',
        'iss': 'https://example.com/issuer',
      };
      for (final MapEntry(:key, :value) in disclosed.entries) {
        final presentation = await _presentRaw(<String>[
          createDisclosure(generateSalt(), key, value),
        ]);
        final result = await _verify(presentation, now: now);
        expect(result['valid'], isFalse, reason: key);
        expect(result['error'], contains('"$key" is not allowed'));
      }
    });

    test('verifier names a clash between disclosed claim names', () async {
      final presentation = await _presentRaw(<String>[
        createDisclosure(generateSalt(), 'a', 1),
        createDisclosure(generateSalt(), 'a.b', 2),
      ]);
      final result = await _verify(presentation);
      expect(result['valid'], isFalse);
      expect(
        result['error'],
        'Disclosure "a.b" conflicts with another disclosed claim',
      );
    });

    test('verifier accepts a zkproof bound to a real issued digest', () async {
      final issued = await _issue(<String, dynamic>{'balance': 5000});
      final decoded = decodeDisclosure(
        (issued['disclosures'] as List<String>).single,
      );

      // The public signals a ClaimThreshold proof would output, computed
      // from the circuit inputs rather than from createDigest, so a change
      // in how createZKJWT writes digests makes this test fail.
      final inputs = await prepareCircuitInputs(
        'balance',
        decoded['salt'] as String,
        decoded['value'],
      );
      final digest = await crypto.poseidonHashFieldElements(<String>[
        inputs['claimNameDigest']!,
        inputs['salt']!,
        inputs['value']!,
      ]);
      final publicSignals = <String>[
        digest,
        inputs['claimNameDigest']!,
        '1000',
      ];

      final presentation = await createPresentation(
        issued['zkJwt'] as String,
        <String>[],
        <Map<String, dynamic>>[
          <String, dynamic>{
            'proof': <String, dynamic>{'pi_a': <String>[]},
            'publicSignals': publicSignals,
            'verificationKeyRefernce': 'ClaimThreshold.groth16.v1',
            'claimName': 'balance',
          },
        ],
      );

      final result = await verifyPresentation(
        presentation,
        _verifySignature,
        allowedAlgorithms: const <String>{_algorithm},
        trustedVkeys: <String, Set<String>>{
          'balance': <String>{'ClaimThreshold.groth16.v1'},
        },
        pullVkeyFunction: (reference) async => <String, dynamic>{},
        // Only the Groth16 check is stubbed: building a real proof needs the
        // compiled circuit and snarkjs, which these tests do not ship.
        verifyZkproof: (vkey, signals, proof) async =>
            signals.join(',') == publicSignals.join(','),
      );

      expect(result['valid'], isTrue, reason: '${result['error']}');
      expect(result['zkproofsValidatedAgainstVkey'], isTrue);
    });

    test('createDigestFromArray reduces claimNameDigest '
        '(raw and pre-reduced agree)', () async {
      // Regression guard: the library must field-reduce the claimNameDigest
      // itself rather than relying on the native helper to auto-reduce.
      // Passing the raw SHA-256 hash and the pre-reduced value must yield the
      // same digest, matching the verifier and a spec-literal implementation.
      const claimName = 'balance';
      const claimValue = 5000;
      final salt = generateSalt();

      final rawClaimNameDigest = hashClaimName(claimName);
      final reducedClaimNameDigest = fieldReduce(rawClaimNameDigest);
      // Sanity: this claim name exceeds the field prime, so reduction matters.
      expect(reducedClaimNameDigest, isNot(equals(rawClaimNameDigest)));

      final digestFromRaw = await createDigestFromArray(<dynamic>[
        rawClaimNameDigest,
        salt,
        claimValue,
      ]);
      final digestFromReduced = await createDigestFromArray(<dynamic>[
        reducedClaimNameDigest,
        salt,
        claimValue,
      ]);

      expect(digestFromRaw, equals(digestFromReduced));
    });

    test('extractDisclosedClaims ignores appended zkproofs', () async {
      final payload = <String, dynamic>{'balance': 5000};
      final issued = await _issue(payload);
      final zkJwt = issued['zkJwt'] as String;

      final disclosure = (issued['disclosures'] as List<String>).first;
      final digest = await createDigest(disclosure);
      final claimNameDigest = fieldReduce(hashClaimName('balance')).toString();

      final zkproof = <String, dynamic>{
        'proof': <String, dynamic>{'pi_a': <String>[]},
        'publicSignals': <String>[digest, claimNameDigest],
        'verificationKeyRefernce': 'vkey-1',
        'claimName': 'balance',
      };

      final presentation = await createPresentation(
        zkJwt,
        <String>[],
        <Map<String, dynamic>>[zkproof],
      );
      // The presentation carries a `*`-separated zkproof after the disclosures.
      expect(presentation, contains('*'));

      final claims = await extractDisclosedClaims(presentation);
      expect(claims['balance'], equals(5000));
    });
  });
}
