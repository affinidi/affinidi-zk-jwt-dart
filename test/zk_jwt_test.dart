import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:zk_jwt/src/core.dart';
import 'package:zk_jwt/src/hash.dart';
import 'package:zk_jwt/src/issuer.dart';
import 'package:zk_jwt/src/verifier.dart';

void main() {
  group('base64url', () {
    test('round-trips arbitrary bytes without padding', () {
      final bytes = Uint8List.fromList(<int>[0, 1, 2, 250, 251, 252, 253]);
      final encoded = base64urlEncode(bytes);

      expect(encoded, isNot(contains('=')));
      expect(encoded, isNot(contains('+')));
      expect(encoded, isNot(contains('/')));
      expect(base64urlDecode(encoded), equals(bytes));
    });

    test('decodes strings that are missing padding', () {
      final encoded = base64urlEncode(Uint8List.fromList(utf8.encode('hi')));
      expect(utf8.decode(base64urlDecode(encoded)), equals('hi'));
    });
  });

  group('stringToBits', () {
    test('emits 8 least-significant-first bits per byte', () {
      // 'A' == 0x41 == 0100 0001 -> LSB first: 1,0,0,0,0,0,1,0
      expect(stringToBits('A'), equals(<int>[1, 0, 0, 0, 0, 0, 1, 0]));
    });

    test('length is a multiple of 8', () {
      expect(stringToBits('hello').length, equals(5 * 8));
    });
  });

  group('generateSalt', () {
    test('produces base64url output of the requested byte length', () {
      final salt = generateSalt();
      expect(base64urlDecode(salt).length, equals(16));
    });

    test('honours a custom length', () {
      expect(base64urlDecode(generateSalt(length: 32)).length, equals(32));
    });

    test('is random across invocations', () {
      expect(generateSalt(), isNot(equals(generateSalt())));
    });
  });

  group('disclosure encode/decode', () {
    test('round-trips a named claim', () {
      final disclosure = createDisclosure('salt123', 'age', 28);
      final decoded = decodeDisclosure(disclosure);

      expect(decoded['salt'], equals('salt123'));
      expect(decoded['name'], equals('age'));
      expect(decoded['value'], equals(28));
    });

    test('round-trips an unnamed (array element) claim', () {
      final disclosure = createDisclosure('salt123', null, 'value');
      final decoded = decodeDisclosure(disclosure);

      expect(decoded['salt'], equals('salt123'));
      expect(decoded.containsKey('name'), isFalse);
      expect(decoded['value'], equals('value'));
    });

    test('rejects a malformed disclosure', () {
      final malformed = base64urlEncode(
        Uint8List.fromList(utf8.encode(jsonEncode(<int>[1]))),
      );
      expect(() => decodeDisclosure(malformed), throwsFormatException);
    });
  });

  group('valueToFieldElement', () {
    test('maps integers and BigInt directly', () {
      expect(valueToFieldElement(42), equals(BigInt.from(42)));
      expect(valueToFieldElement(BigInt.from(7)), equals(BigInt.from(7)));
    });

    test('maps booleans to 0/1', () {
      expect(valueToFieldElement(true), equals(BigInt.one));
      expect(valueToFieldElement(false), equals(BigInt.zero));
    });

    test('maps null to zero', () {
      expect(valueToFieldElement(null), equals(BigInt.zero));
    });

    test('parses numeric strings as integers', () {
      expect(valueToFieldElement('123'), equals(BigInt.from(123)));
    });

    test('hashes non-numeric strings deterministically', () {
      expect(valueToFieldElement('USA'), equals(valueToFieldElement('USA')));
      expect(
        valueToFieldElement('USA'),
        isNot(equals(valueToFieldElement('CAN'))),
      );
    });

    test('hashes maps and lists via their canonical JSON encoding', () {
      expect(
        valueToFieldElement(<String, dynamic>{'a': 1}),
        equals(valueToFieldElement(<String, dynamic>{'a': 1})),
      );
      expect(
        valueToFieldElement(<int>[1, 2, 3]),
        equals(valueToFieldElement(<int>[1, 2, 3])),
      );
    });

    test('reduces negative integers into the field [0, p)', () {
      final prime = BigInt.parse(
        '21888242871839275222246405745257275088548364400416034343698204186575808495617',
      );
      final reduced = valueToFieldElement(-1);
      expect(reduced, equals(prime - BigInt.one));
      expect(reduced.sign, isNot(-1));
      expect(reduced, greaterThanOrEqualTo(BigInt.zero));
      expect(reduced, lessThan(prime));
    });

    test('reduces negative numeric strings into the field', () {
      expect(valueToFieldElement('-1'), equals(valueToFieldElement(-1)));
    });

    test('always returns a value within the field for hashed strings', () {
      final prime = BigInt.parse(
        '21888242871839275222246405745257275088548364400416034343698204186575808495617',
      );
      final reduced = valueToFieldElement('a-long-non-numeric-claim-value');
      expect(reduced, greaterThanOrEqualTo(BigInt.zero));
      expect(reduced, lessThan(prime));
    });
  });

  group('fieldReduce', () {
    test('leaves small values unchanged', () {
      expect(fieldReduce(BigInt.from(5)), equals(BigInt.from(5)));
    });

    test('reduces values at or above the field prime', () {
      final prime = BigInt.parse(
        '21888242871839275222246405745257275088548364400416034343698204186575808495617',
      );
      expect(fieldReduce(prime), equals(BigInt.zero));
      expect(fieldReduce(prime + BigInt.one), equals(BigInt.one));
    });
  });

  group('hashClaimName', () {
    test('is deterministic and distinct per name', () {
      expect(hashClaimName('email'), equals(hashClaimName('email')));
      expect(hashClaimName('email'), isNot(equals(hashClaimName('name'))));
    });
  });

  group('saltToFieldElement', () {
    test('accepts base64url strings and raw bytes equivalently', () {
      final bytes = Uint8List.fromList(<int>[1, 2, 3, 4]);
      final asString = base64urlEncode(bytes);

      expect(saltToFieldElement(asString), equals(saltToFieldElement(bytes)));
    });

    test('rejects unsupported types', () {
      expect(() => saltToFieldElement(42), throwsArgumentError);
    });
  });

  group('prepareCircuitInputs', () {
    test('returns decimal string inputs for the circuit', () async {
      final inputs = await prepareCircuitInputs('balance', generateSalt(), 100);

      expect(inputs['value'], equals('100'));
      expect(BigInt.tryParse(inputs['claimNameDigest']!), isNotNull);
      expect(BigInt.tryParse(inputs['salt']!), isNotNull);
    });

    test('field-reduces claimNameDigest to match the verifier', () async {
      // The verifier compares against fieldReduce(hashClaimName(...)), and most
      // real claim names exceed the BN254 prime, so the digest must be reduced.
      const claimName = 'balance';
      final inputs = await prepareCircuitInputs(claimName, generateSalt(), 100);

      final expected = fieldReduce(hashClaimName(claimName));
      expect(inputs['claimNameDigest'], equals(expected.toString()));
      // Sanity: the raw (unreduced) hash differs for names that exceed p.
      expect(inputs['claimNameDigest'], isNot(hashClaimName(claimName)));
    });

    test('emits claimNameDigest within the field [0, p)', () async {
      final prime = BigInt.parse(
        '21888242871839275222246405745257275088548364400416034343698204186575808495617',
      );
      final inputs = await prepareCircuitInputs('email', generateSalt(), 1);
      final digest = BigInt.parse(inputs['claimNameDigest']!);
      expect(digest, greaterThanOrEqualTo(BigInt.zero));
      expect(digest, lessThan(prime));
    });
  });

  group('verifyPresentation registered claims', () {
    final now = DateTime.utc(2026, 1, 1);
    final nowSeconds = now.millisecondsSinceEpoch ~/ 1000;

    Future<Map<String, dynamic>> verify(
      String token, {
      String? expectedAudience,
      Set<String> allowedAlgorithms = defaultAllowedAlgorithms,
      bool requireExpiration = false,
      Duration clockSkew = Duration.zero,
    }) => verifyPresentation(
      token,
      _acceptSignature,
      expectedAudience: expectedAudience,
      allowedAlgorithms: allowedAlgorithms,
      requireExpiration: requireExpiration,
      now: now,
      clockSkew: clockSkew,
    );

    test('accepts a token inside its validity window', () async {
      final result = await verify(
        _jwt({'exp': nowSeconds + 60, 'nbf': nowSeconds - 60}),
      );
      expect(result['valid'], isTrue);
    });

    test('accepts a token without exp, nbf or aud', () async {
      expect((await verify(_jwt({})))['valid'], isTrue);
    });

    test('rejects an expired token', () async {
      final result = await verify(_jwt({'exp': nowSeconds}));
      expect(result['valid'], isFalse);
      expect(result['error'], 'JWT has expired');
    });

    test('rejects a token that is not yet valid', () async {
      final result = await verify(_jwt({'nbf': nowSeconds + 1}));
      expect(result['valid'], isFalse);
      expect(result['error'], 'JWT is not yet valid');
    });

    test('applies clockSkew to exp and nbf', () async {
      const skew = Duration(seconds: 30);
      expect(
        (await verify(
          _jwt({'exp': nowSeconds - 10}),
          clockSkew: skew,
        ))['valid'],
        isTrue,
      );
      expect(
        (await verify(
          _jwt({'nbf': nowSeconds + 10}),
          clockSkew: skew,
        ))['valid'],
        isTrue,
      );
    });

    test('rejects exp and nbf that are not numbers', () async {
      expect((await verify(_jwt({'exp': 'tomorrow'})))['valid'], isFalse);
      expect((await verify(_jwt({'nbf': true})))['valid'], isFalse);
    });

    test('checks aud only when an expected audience is given', () async {
      final token = _jwt({'aud': 'verifier-a'});
      expect((await verify(token))['valid'], isTrue);
      expect(
        (await verify(token, expectedAudience: 'verifier-a'))['valid'],
        isTrue,
      );
      final other = await verify(token, expectedAudience: 'verifier-b');
      expect(other['valid'], isFalse);
      expect(other['error'], 'JWT audience does not match');
    });

    test('accepts an aud list that contains the expected audience', () async {
      final token = _jwt({
        'aud': <String>['verifier-a', 'verifier-b'],
      });
      expect(
        (await verify(token, expectedAudience: 'verifier-b'))['valid'],
        isTrue,
      );
    });

    test('rejects a missing aud when an audience is expected', () async {
      expect(
        (await verify(_jwt({}), expectedAudience: 'verifier-a'))['valid'],
        isFalse,
      );
    });

    test('rejects alg none even when the signature callback accepts', () async {
      for (final alg in ['none', 'NONE', '']) {
        final result = await verify(
          _jwt({}, header: {'alg': alg, 'typ': 'zk+jwt'}),
        );
        expect(result['valid'], isFalse, reason: alg);
      }
      expect(
        (await verify(_jwt({}, header: {'typ': 'zk+jwt'})))['valid'],
        isFalse,
      );
    });

    test('enforces allowedAlgorithms when given', () async {
      final token = _jwt({});
      expect(
        (await verify(token, allowedAlgorithms: {'ES256'}))['valid'],
        isTrue,
      );
      expect(
        (await verify(token, allowedAlgorithms: {'EdDSA'}))['valid'],
        isFalse,
      );
    });

    test('accepts only ES256 and EdDSA by default', () async {
      for (final alg in ['ES256', 'EdDSA']) {
        final result = await verify(
          _jwt({}, header: {'alg': alg, 'typ': 'zk+jwt'}),
        );
        expect(result['valid'], isTrue, reason: alg);
      }
      for (final alg in ['HS256', 'RS256', 'es256']) {
        final result = await verify(
          _jwt({}, header: {'alg': alg, 'typ': 'zk+jwt'}),
        );
        expect(result['valid'], isFalse, reason: alg);
        expect(result['error'], 'JWT alg "$alg" is not allowed');
      }
    });

    test('rejects alg none even when allowedAlgorithms lists it', () async {
      final result = await verify(
        _jwt({}, header: {'alg': 'none', 'typ': 'zk+jwt'}),
        allowedAlgorithms: {'none'},
      );
      expect(result['valid'], isFalse);
    });

    test('rejects a token without exp when requireExpiration is set', () async {
      final missing = await verify(_jwt({}), requireExpiration: true);
      expect(missing['valid'], isFalse);
      expect(missing['error'], 'JWT has no exp');
      expect(
        (await verify(
          _jwt({'exp': nowSeconds + 60}),
          requireExpiration: true,
        ))['valid'],
        isTrue,
      );
    });

    test('throws on a negative clockSkew', () {
      expect(
        () => verify(_jwt({}), clockSkew: const Duration(seconds: -1)),
        throwsArgumentError,
      );
    });
  });

  group('verifyPresentation zkproofs fail closed', () {
    const digest = '12345';
    final trusted = <String, Set<String>>{
      'balance': <String>{'vkey-1'},
    };
    late int pullCalls;
    late int verifyCalls;

    // A forged proof: junk `proof`, but a digest that is in `_sd` and a
    // matching claim-name hash, so it passes every structural check.
    String presentation({String claimName = 'balance'}) {
      final zkproof = <String, dynamic>{
        'proof': <String, dynamic>{'pi_a': <String>[]},
        'publicSignals': <String>[
          digest,
          fieldReduce(hashClaimName(claimName)).toString(),
        ],
        'verificationKeyRefernce': 'vkey-1',
        'claimName': claimName,
      };
      final encoded = base64urlEncode(
        Uint8List.fromList(utf8.encode(jsonEncode(zkproof))),
      );
      return '${_jwt({}, sd: <String>[digest])}*$encoded';
    }

    Future<Map<String, dynamic>> pull(String reference) async {
      pullCalls++;
      return <String, dynamic>{'ref': reference};
    }

    Future<bool> acceptAll(
      Map<String, dynamic> vkey,
      List<String> publicSignals,
      Map<String, dynamic> proof,
    ) async {
      verifyCalls++;
      return true;
    }

    setUp(() {
      pullCalls = 0;
      verifyCalls = 0;
    });

    test('accepts a proof the verifier accepts', () async {
      final result = await verifyPresentation(
        presentation(),
        _acceptSignature,
        pullVkeyFunction: pull,
        verifyZkproof: acceptAll,
        trustedVkeys: trusted,
      );
      expect(result['valid'], isTrue);
      expect(result['zkproofsValidatedAgainstVkey'], isTrue);
      expect(pullCalls, 1);
      expect(verifyCalls, 1);
    });

    test('rejects zkproofs when no callbacks are supplied', () async {
      final result = await verifyPresentation(
        presentation(),
        _acceptSignature,
        trustedVkeys: trusted,
      );
      expect(result['valid'], isFalse);
      expect(result['error'], contains('not both supplied'));
    });

    test('rejects zkproofs when only pullVkeyFunction is supplied', () async {
      final result = await verifyPresentation(
        presentation(),
        _acceptSignature,
        pullVkeyFunction: pull,
        trustedVkeys: trusted,
      );
      expect(result['valid'], isFalse);
      expect(pullCalls, 0);
    });

    test('rejects zkproofs when only verifyZkproof is supplied', () async {
      final result = await verifyPresentation(
        presentation(),
        _acceptSignature,
        verifyZkproof: acceptAll,
        trustedVkeys: trusted,
      );
      expect(result['valid'], isFalse);
      expect(verifyCalls, 0);
    });

    test('rejects zkproofs when trustedVkeys is not supplied', () async {
      final result = await verifyPresentation(
        presentation(),
        _acceptSignature,
        pullVkeyFunction: pull,
        verifyZkproof: acceptAll,
      );
      expect(result['valid'], isFalse);
      expect(result['error'], contains('trustedVkeys'));
      expect(pullCalls, 0);
    });

    test('rejects a proof the verifier does not accept', () async {
      final result = await verifyPresentation(
        presentation(),
        _acceptSignature,
        pullVkeyFunction: pull,
        verifyZkproof: (vkey, publicSignals, proof) async => false,
        trustedVkeys: trusted,
      );
      expect(result['valid'], isFalse);
      expect(result['error'], contains('Failed to validate zkproof'));
    });

    test('rejects a claim absent from trustedVkeys', () async {
      final result = await verifyPresentation(
        presentation(claimName: 'age'),
        _acceptSignature,
        pullVkeyFunction: pull,
        verifyZkproof: acceptAll,
        trustedVkeys: trusted,
      );
      expect(result['valid'], isFalse);
      expect(result['error'], contains('Untrusted verification key'));
      expect(pullCalls, 0);
    });

    test('presentations without zkproofs need no zk options', () async {
      final result = await verifyPresentation(_jwt({}), _acceptSignature);
      expect(result['valid'], isTrue);
      expect(result['zkproofsValidatedAgainstVkey'], isFalse);
    });

    test('blank zkproof segments are not treated as proofs', () async {
      final result = await verifyPresentation('${_jwt({})}*', _acceptSignature);
      expect(result['valid'], isTrue);
      expect(result['zkproofsValidatedAgainstVkey'], isFalse);
    });
  });

  group('createZKJWT', () {
    test('rejects alg none', () {
      expect(
        () => createZKJWT(
          <String, dynamic>{},
          (data) async => Uint8List(0),
          algorithm: 'none',
        ),
        throwsArgumentError,
      );
    });
  });
}

// Tokens with no disclosures, so no Poseidon hashing is needed.
String _jwt(
  Map<String, dynamic> claims, {
  Map<String, dynamic> header = const {'alg': 'ES256', 'typ': 'zk+jwt'},
  List<String> sd = const <String>[],
}) {
  String part(Map<String, dynamic> json) =>
      base64urlEncode(Uint8List.fromList(utf8.encode(jsonEncode(json))));
  return '${part(header)}.'
      '${part({'_sd': sd, '_sd_alg': 'poseidon-v1', ...claims})}.'
      'c2ln';
}

Future<bool> _acceptSignature(String _) async => true;
