import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';
import 'package:fl_clash/common/huyun_update_client.dart';
import 'package:fl_clash/common/huyun_update_crypto.dart';
import 'package:flutter_test/flutter_test.dart';

const _edPk = 'ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ';
const _srvXPk = 'WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns';
const _cliXSk = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A';
const _bootKey = 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4A';
const _nonce12 = 'CgsMDQ4PEBESExQV';

const _bootWire =
    'v1.CgsMDQ4PEBESExQVKjN7tXy5heVlycL2dqQG5kMRonklD-KgWQQA-WCkOAEM4wKjx2WR-'
    'EBVjVOgfIWJeqXoqR9huNiHtpL77uKY5dBlTsCaW1aPN4lmpF_Idvxjok1LKxLMhNzFlZXV'
    'LMvTJTv7-gMfybNAOrrd6bbInOaCnk76XUzGh1nqPWAPyFvHTFlSrmEuApbU-5ny4uTKwon'
    'vWkcvEAIpKtgl_WwSmOCUonjwhWUyc7jjRz-fA8aNgEonywMsmJOFunyWJl5cFNlnbM8mSR'
    'iX7j5Mx3J_8cgW8Y-KP64pkL15QWwsWIizmuysHp6ZVE0OdM9N9NDO_iooFumHBQG3m1LPG'
    'F6lFFNBM02cNbwxk2d5WiwbMw';

const _txtChunks = [
  'hy1:0/4:v1.CgsMDQ4PEBESExQVKjN7tXy5heVlycL2dqQG5kMRonklD-KgWQQA-WCkOAEM4wKjx2WR-EBVjVOgfIWJeqXoqR9huNiHt',
  'hy1:1/4:pL77uKY5dBlTsCaW1aPN4lmpF_Idvxjok1LKxLMhNzFlZXVLMvTJTv7-gMfybNAOrrd6bbInOaCnk76XUzGh1nqPWAPyFvHT',
  'hy1:2/4:FlSrmEuApbU-5ny4uTKwonvWkcvEAIpKtgl_WwSmOCUonjwhWUyc7jjRz-fA8aNgEonywMsmJOFunyWJl5cFNlnbM8mSRiX7',
  'hy1:3/4:j5Mx3J_8cgW8Y-KP64pkL15QWwsWIizmuysHp6ZVE0OdM9N9NDO_iooFumHBQG3m1LPGF6lFFNBM02cNbwxk2d5WiwbMw',
];

const _expectedReqCt =
    'MxgRgOwJfnjq1-O5X5dRpjga04Zpf5fznV_-FKwW7qRj09PFoR8Wmz5KYYT9HaH3eAHjMi7X'
    'oTpC73vE8GzVpjSPVkt5ghyRs5cYo_pN7XUT9ycLPjRLdu7iiyfLDMx_BWUQrg4bw-ksrZ3L'
    'Zdzt-oBtCQLoaIcXr4KYvKwq-8P3kVrQqZi2TgVrM5UekisUG9TeSBM0nwUvLPhC';

const _respEnv = {
  'v': 1,
  'n': 'Hh8gISIjJCUmJygp',
  'ct':
      'Q-Y9XYBzxtKwsl-MZvkqIU6hA7hkpva7IUU_0rUcP0pGGOobgGh0TxDgqcdQDbqLOziZ1HY'
      'DcjTvSXcwh6FSAbvQHYXj6rKwLHnKbdWGpWcCSSyV-BTuS49B1fGAcGJk3eanhIg2JLHL-M'
      'rynFH20QBkTIw4DPvd0p5oRMilRNN0-7ltxuk2nlaBWvdVoGOI08-iAVpttECFdPy0-4FhY'
      'HUKlKK_GlEiZ7Kv2HlU-jUq_yQmV9DtN5wLrtF8v9gFBKSMTrbClLX5H6QG4APeYAcdlZWI'
      '8x28nr1QBEUEZPdULvwcaNoXnzd7K2GF52aitGKONAAwM7xmjRxnSnftfjcMWbvHI-g9wzE'
      '1h11Qi89xkkndj47qYlTUr_M8awgweU8rpr9yOcugZw4q4jRDZlIdqy8Hx0V5Cdj7h_mhsf'
      'cF3yorfBZ3F0Jj6ZsQDV-mopBaXHBY0aelo-jdXTG0SQUTxc1Swo18Sx7xGaDB1OCfRf0v_'
      'gMsnhe5AT0ZWub44vGviZfSh3oVCxzWm1js_DOclpMs4CnREqBq95hlvdHkmC_BuholYRqh'
      'UQZlNQ',
};

const _streamKey = 'te8QChLJMFMDj9QAeYeNQgqvhlAbzOutxWVw5FKuhC0';
const _streamPlainLen = 199;
const _streamPlainSha256 =
    '91ef90f613c15c2d2bb7d7bf997b70d9ff74fc43757324666d23dec96a529f75';
const _streamWireB64 =
    'SFlGUwEADAAyMzQ1Njc4OQAAAAAAAADHAAAAdACKFPM3k5o-qYtxo65WEc7vTKV_ERvgJcQZ'
    'dUcoF3jA3ucGHeYWDzUInc0anJHw52Ze26wPMI3gRTQdVXnuH8x1N_pwYfJh14bATnRopHsW'
    'pI9ja8aAbkbKO0dkUr0iw5CI6fPDUCRfLTXqJVidfBlASP__vgAAAHMBZZwbLPXYtHBYHwVU'
    'WdlSI1l9niyFogiuLdagtC0i6YoXxJmQOo6XYVLR1DaA2uDA7g3MQgYjVn7ma9ebHnZdjPUj'
    'n2UKSx4k1r4QWj8nARnKQ0AKieUQndEjnN9Yn2q-u61Y_dy3AkAcXBddBjqY2JmGkA';

class _ScriptedAdapter implements HttpClientAdapter {
  _ScriptedAdapter(this.handler);

  final Future<ResponseBody> Function(RequestOptions options) handler;
  final List<Uri> requested = [];

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) {
    requested.add(options.uri);
    return handler(options);
  }

  @override
  void close({bool force = false}) {}
}

void main() {
  group('HYFC-v1 Python <-> Dart cross-language golden vectors', () {
    test('reassembles TXT chunks and opens Python-sealed bootstrap', () async {
      final joined = joinBootstrapTxtRecords([
        'v=spf1 ~all',
        ..._txtChunks.reversed,
      ]);
      expect(joined, _bootWire);
      expect(_bootWire.contains('198.51.100.10'), isFalse);

      final opened = await openBootstrapEnvelope(
        wireBlob: joined,
        ed25519PublicKey: b64uDecode(_edPk),
        bootstrapKey: b64uDecode(_bootKey),
      );
      expect(opened['v'], 1);
      expect(opened['seq'], 3);
      final endpoints = opened['endpoints'] as List<dynamic>;
      expect((endpoints.first as Map)['base'], 'https://198.51.100.10:60000');
    });

    test(
      'produces byte-identical X25519+HKDF+AEAD request and opens Python response',
      () async {
        final sealed = await sealClientRequest(
          payload: {
            'v': 1,
            'ts': 1797533600,
            'rid': '0123456789abcdef0123456789abcdef',
            'channel': 'stable',
            'app_id': huyunUpdateAppId,
            'current_version': '0.9.6',
          },
          serverX25519PublicKey: b64uDecode(_srvXPk),
          aadPrefix: hyfcCheckReqAadPrefix,
          ephemeralSeed: b64uDecode(_cliXSk),
          nonce: b64uDecode(_nonce12),
        );
        expect(sealed.envelope['ct'], _expectedReqCt);
        expect(b64uEncode(sealed.streamKey), _streamKey);

        final manifest = await openServerResponse(
          envelope: Map<String, dynamic>.from(_respEnv),
          ed25519PublicKey: b64uDecode(_edPk),
          respKey: sealed.respKey,
          clientEpk: sealed.clientEpk,
          reqNonce: sealed.reqNonce,
        );
        expect(manifest['rid'], '0123456789abcdef0123456789abcdef');
        final release = manifest['release'] as Map<String, dynamic>;
        expect(release['tag_name'], 'v0.9.7');
        expect(release['body'], 'Cross-lang golden');
      },
    );

    test(
      'decrypts 2-chunk Python HYFS STREAM and rejects tampering/truncation',
      () async {
        final wire = b64uDecode(_streamWireB64);
        final key = b64uDecode(_streamKey);
        expect(
          utf8.decode(wire, allowMalformed: true).contains('HUYUN-TEST-APK'),
          isFalse,
        );

        final dec = HyfcStreamDecryptor(
          key,
          Uint8List.sublistView(wire, 0, hyfcStreamHeaderLen),
        );
        expect(dec.plainSize, _streamPlainLen);

        var pos = hyfcStreamHeaderLen;
        final out = BytesBuilder(copy: false);
        while (pos < wire.length) {
          final hdr = ByteData.sublistView(wire, pos, pos + 5);
          final ctLen = hdr.getUint32(0, Endian.big);
          final flag = wire[pos + 4];
          pos += 5;
          final plain = await dec.decryptFrame(
            flag,
            Uint8List.sublistView(wire, pos, pos + ctLen),
          );
          pos += ctLen;
          out.add(plain);
        }
        expect(dec.finished, isTrue);
        final decrypted = out.takeBytes();
        expect(decrypted.length, _streamPlainLen);
        expect(sha256.convert(decrypted).toString(), _streamPlainSha256);

        // Flipping a single ciphertext bit must fail AEAD authentication.
        final tampered = Uint8List.fromList(wire);
        tampered[tampered.length - 5] ^= 0x01;
        final dec2 = HyfcStreamDecryptor(
          key,
          Uint8List.sublistView(tampered, 0, hyfcStreamHeaderLen),
        );
        final firstLen = ByteData.sublistView(
          tampered,
          24,
          28,
        ).getUint32(0, Endian.big);
        await dec2.decryptFrame(
          tampered[28],
          Uint8List.sublistView(tampered, 29, 29 + firstLen),
        );
        final secondPos = 29 + firstLen;
        final secondLen = ByteData.sublistView(
          tampered,
          secondPos,
          secondPos + 4,
        ).getUint32(0, Endian.big);
        await expectLater(
          dec2.decryptFrame(
            tampered[secondPos + 4],
            Uint8List.sublistView(
              tampered,
              secondPos + 5,
              secondPos + 5 + secondLen,
            ),
          ),
          throwsA(isA<HyfcCryptoException>()),
        );
      },
    );
  });

  group('HuyunUpdateClient dynamic bootstrap', () {
    test('resolves endpoints from DoH TXT records', () async {
      final adapter = _ScriptedAdapter((options) async {
        final answer = [
          for (final chunk in _txtChunks.reversed)
            {'name': huyunBootstrapDnsName, 'type': 16, 'data': '"$chunk"'},
        ];
        return ResponseBody.fromString(
          jsonEncode({'Status': 0, 'Answer': answer}),
          200,
          headers: {
            Headers.contentTypeHeader: ['application/dns-json'],
          },
        );
      });
      final dio = Dio()..httpClientAdapter = adapter;
      addTearDown(dio.close);

      final client = HuyunUpdateClient(
        dio: dio,
        ed25519PublicKeyB64: _edPk,
        bootstrapKeyB64: _bootKey,
        clock: () =>
            DateTime.fromMillisecondsSinceEpoch(1797533600 * 1000, isUtc: true),
      );
      final boot = await client.resolveBootstrap();
      expect(boot.seq, 3);
      expect(
        boot.endpoints.single.baseUri.toString(),
        'https://198.51.100.10:60000',
      );
      expect(
        boot.endpoints.single.endpointUri('check').toString(),
        'https://198.51.100.10:60000/u/fc386/check',
      );
      expect(
        adapter.requested.every((u) => u.queryParameters['type'] == '16'),
        isTrue,
      );
    });

    test(
      'falls back to encrypted HTTPS mirrors when all DoH resolvers fail',
      () async {
        final adapter = _ScriptedAdapter((options) async {
          if (options.uri.path.contains('fc-boot.txt')) {
            return ResponseBody.fromString(_bootWire, 200);
          }
          return ResponseBody.fromString('', 503);
        });
        final dio = Dio()..httpClientAdapter = adapter;
        addTearDown(dio.close);

        final client = HuyunUpdateClient(
          dio: dio,
          ed25519PublicKeyB64: _edPk,
          bootstrapKeyB64: _bootKey,
          dohResolvers: const ['https://dns.alidns.com/resolve'],
          fallbackMirrors: const ['https://docs.huyun.icu/mirror/fc-boot.txt'],
          clock: () => DateTime.fromMillisecondsSinceEpoch(
            1797533600 * 1000,
            isUtc: true,
          ),
        );
        final boot = await client.resolveBootstrap();
        expect(boot.seq, 3);
        expect(adapter.requested.map((u) => u.host), [
          'dns.alidns.com',
          'dns.alidns.com',
          'docs.huyun.icu',
        ]);
      },
    );

    test('rejects expired bootstrap payloads', () async {
      final adapter = _ScriptedAdapter((_) async {
        return ResponseBody.fromString(_bootWire, 200);
      });
      final dio = Dio()..httpClientAdapter = adapter;
      addTearDown(dio.close);

      final client = HuyunUpdateClient(
        dio: dio,
        ed25519PublicKeyB64: _edPk,
        bootstrapKeyB64: _bootKey,
        dohResolvers: const [],
        fallbackMirrors: const ['https://docs.huyun.icu/mirror/fc-boot.txt'],
        clock: () =>
            DateTime.fromMillisecondsSinceEpoch(1900000000 * 1000, isUtc: true),
      );
      await expectLater(
        client.resolveBootstrap(),
        throwsA(isA<HyfcCryptoException>()),
      );
    });
  });
}
