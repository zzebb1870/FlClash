import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:dio/dio.dart';
import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/common/release_version.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/action.dart';
import 'package:fl_clash/providers/config.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/ui/ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  group('HuyunRemotePolicy parsing and validation', () {
    test('parses valid full policy with settings and notice', () {
      final policy = HuyunRemotePolicy.tryParse({
        'schema': 1,
        'rev': 3,
        'updated_at': 1797600000,
        'min_app_version': '0.9.9',
        'max_app_version': '1.2.0',
        'settings': {
          'delay_test_timeout': 1000,
          'auto_check_update': true,
          'check_certificate': true,
          'vpn_ipv6': true,
          'unified_delay': true,
          'tcp_concurrent': true,
          'ipv6': true,
          'dns_ipv6': true,
          'test_url': 'https://cp.cloudflare.com/generate_204',
          'geo_auto_update': true,
          'geo_update_interval': 12,
          'geox_url': {
            'mmdb': 'https://example.com/geoip.metadb',
            'geosite': 'https://example.com/geosite.dat',
          },
          'update_channel': 'stable',
        },
        'notice': {
          'id': 'notice-2026-12',
          'title': 'Config Sync',
          'message': 'Recommended settings updated.',
          'level': 'warning',
          'url': 'https://docs.huyun.icu/',
        },
      });

      expect(policy, isNotNull);
      expect(policy!.rev, 3);
      expect(policy.delayTestTimeout, 1000);
      expect(policy.testUrl, 'https://cp.cloudflare.com/generate_204');
      expect(policy.geoUpdateInterval, 12);
      expect(policy.geoXUrl, {
        GeoResource.MMDB: 'https://example.com/geoip.metadb',
        GeoResource.GEOSITE: 'https://example.com/geosite.dat',
      });
      expect(policy.updateChannel, UpdateChannel.stable);
      expect(policy.notice?.id, 'notice-2026-12');
      expect(policy.notice?.level, BannerLevel.warning);
      expect(policy.notice?.displayText, 'Config Sync: Recommended settings updated.');
    });

    test('rejects unsafe, out-of-range, or empty policies', () {
      final badPayloads = <Object?>[
        null,
        'invalid',
        {'schema': 2, 'rev': 1, 'settings': {'ipv6': true}},
        {'schema': 1, 'rev': 0, 'settings': {'ipv6': true}},
        {'schema': 1, 'rev': 1, 'settings': <String, Object?>{}},
        {'schema': 1, 'rev': 1, 'settings': {'delay_test_timeout': 1500}},
        {'schema': 1, 'rev': 1, 'settings': {'test_url': 'http://example.com/204'}},
        {'schema': 1, 'rev': 1, 'settings': {'test_url': 'https://u:p@example.com/204'}},
        {'schema': 1, 'rev': 1, 'settings': {'geo_update_interval': 0}},
        {'schema': 1, 'rev': 1, 'settings': {'geo_update_interval': 169}},
        {'schema': 1, 'rev': 1, 'settings': {'geox_url': {'bad': 'https://example.com/x'}}},
        {'schema': 1, 'rev': 1, 'settings': {'geox_url': {'mmdb': 'http://example.com/x'}}},
        {'schema': 1, 'rev': 1, 'settings': {'update_channel': 'nightly'}},
        {'schema': 1, 'rev': 1, 'min_app_version': '1.0.0', 'max_app_version': '0.9.0', 'settings': {'ipv6': true}},
        {'schema': 1, 'rev': 1, 'notice': {'id': '../bad', 'message': 'hi'}},
        {'schema': 1, 'rev': 1, 'notice': {'id': 'ok', 'message': 'hi', 'url': 'javascript:alert(1)'}},
      ];

      for (final payload in badPayloads) {
        expect(HuyunRemotePolicy.tryParse(payload), isNull, reason: '$payload');
      }
    });

    test('checks min and max version bounds accurately', () {
      final policy = HuyunRemotePolicy.tryParse({
        'schema': 1,
        'rev': 1,
        'min_app_version': '0.9.9',
        'max_app_version': '1.0.0',
        'settings': {'delay_test_timeout': 2000},
      })!;

      expect(policy.appliesToVersion(const ReleaseVersion(0, 9, 8)), isFalse);
      expect(policy.appliesToVersion(const ReleaseVersion(0, 9, 9)), isTrue);
      expect(policy.appliesToVersion(const ReleaseVersion(1, 0, 0)), isTrue);
      expect(policy.appliesToVersion(const ReleaseVersion(1, 0, 1)), isFalse);
    });
  });

  group('HuyunRemotePolicy application', () {
    test('updates only specified fields and preserves user config', () {
      const base = Config(
        currentProfileId: 42,
        themeProps: defaultThemeProps,
        appSettingProps: AppSettingProps(
          delayTestTimeout: 8000,
          autoCheckUpdate: false,
        ),
        vpnProps: VpnProps(ipv6: false),
        patchClashConfig: PatchClashConfig(
          mixedPort: 17890,
          unifiedDelay: false,
          tcpConcurrent: false,
          ipv6: false,
          generalOverrideKeys: {GeneralOverrideKey.tcpConcurrent},
          dns: Dns(ipv6: false),
          dnsOverrideKeys: {DnsOverrideKey.enable},
        ),
      );
      final policy = HuyunRemotePolicy.tryParse({
        'schema': 1,
        'rev': 2,
        'settings': {
          'delay_test_timeout': 2000,
          'vpn_ipv6': true,
          'unified_delay': true,
          'test_url': 'https://cp.cloudflare.com/generate_204',
          'dns_ipv6': true,
          'geox_url': {'mmdb': 'https://example.com/geoip.metadb'},
        },
      })!;

      final applied = policy.applyTo(base);
      expect(applied.currentProfileId, 42);
      expect(applied.patchClashConfig.mixedPort, 17890);
      expect(applied.appSettingProps.delayTestTimeout, 2000);
      expect(applied.appSettingProps.autoCheckUpdate, isFalse);
      expect(applied.vpnProps.ipv6, isTrue);
      expect(applied.patchClashConfig.unifiedDelay, isTrue);
      expect(applied.patchClashConfig.tcpConcurrent, isFalse);
      expect(
        applied.patchClashConfig.testUrl,
        'https://cp.cloudflare.com/generate_204',
      );
      expect(
        applied.patchClashConfig.generalOverrideKeys,
        containsAll([
          GeneralOverrideKey.tcpConcurrent,
          GeneralOverrideKey.unifiedDelay,
          GeneralOverrideKey.testUrl,
        ]),
      );
      expect(applied.patchClashConfig.dns.ipv6, isTrue);
      expect(
        applied.patchClashConfig.dnsOverrideKeys,
        containsAll([DnsOverrideKey.enable, DnsOverrideKey.ipv6]),
      );
      expect(
        applied.patchClashConfig.geoXUrl[GeoResource.MMDB],
        'https://example.com/geoip.metadb',
      );
      expect(
        applied.patchClashConfig.geoXUrl[GeoResource.GEOSITE],
        defaultGeoXUrl[GeoResource.GEOSITE],
      );
    });

    test('UpdateAction applies monotonic revisions once and keeps manual edits', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      SharedPreferences.setMockInitialValues({});
      await preferences.rebind();

      globalState.packageInfo = PackageInfo(
        appName: appDisplayName,
        packageName: huyunUpdateAppId,
        version: '0.9.9',
        buildNumber: '2026122001',
      );

      const initial = Config(
        themeProps: defaultThemeProps,
        appSettingProps: AppSettingProps(delayTestTimeout: 8000),
      );
      final container = ProviderContainer(
        overrides: buildConfigOverrides(initial),
      );
      addTearDown(container.dispose);
      container.listen(configProvider, (_, _) {}, fireImmediately: true);

      final action = container.read(updateActionProvider.notifier);

      final rev1 = HuyunRemotePolicy.tryParse({
        'schema': 1,
        'rev': 1,
        'settings': {'delay_test_timeout': 2000},
        'notice': {'id': 'n1', 'message': 'Sync ok', 'level': 'info'},
      })!;

      expect(await action.applyRemotePolicy(rev1), isTrue);
      expect(container.read(appSettingProvider).delayTestTimeout, 2000);
      expect(await preferences.getHuyunPolicyRev(), 1);
      expect(await preferences.getHuyunNoticeId(), 'n1');

      container
          .read(appSettingProvider.notifier)
          .update((state) => state.copyWith(delayTestTimeout: 5000));

      expect(await action.applyRemotePolicy(rev1), isFalse);
      expect(container.read(appSettingProvider).delayTestTimeout, 5000);

      final futureOnly = HuyunRemotePolicy.tryParse({
        'schema': 1,
        'rev': 2,
        'min_app_version': '1.0.0',
        'settings': {'delay_test_timeout': 500},
      })!;
      expect(await action.applyRemotePolicy(futureOnly), isFalse);
      expect(container.read(appSettingProvider).delayTestTimeout, 5000);
      expect(await preferences.getHuyunPolicyRev(), 1);

      final rev2 = HuyunRemotePolicy.tryParse({
        'schema': 1,
        'rev': 2,
        'settings': {'delay_test_timeout': 1000},
      })!;
      expect(await action.applyRemotePolicy(rev2), isTrue);
      expect(container.read(appSettingProvider).delayTestTimeout, 1000);
      expect(await preferences.getHuyunPolicyRev(), 2);
    });

    test('HuyunUpdateClient decrypts signed policy even when release is null', () async {
      final ed25519 = Ed25519();
      final x25519 = X25519();
      final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
      final aead = Chacha20.poly1305Aead();

      final edKp = await ed25519.newKeyPair();
      final edPkBytes = Uint8List.fromList((await edKp.extractPublicKey()).bytes);
      final srvXKp = await x25519.newKeyPair();
      final srvXPkBytes = Uint8List.fromList(
        (await srvXKp.extractPublicKey()).bytes,
      );
      final bootKey = randomSecureBytes(32);
      const nowSec = 1797600000;

      final bootJson = canonicalJsonBytes({
        'v': 1,
        'seq': 1,
        'iat': nowSec - 60,
        'exp': nowSec + 86400,
        'endpoints': [
          {
            'base': 'https://198.51.100.10:60000',
            'path': '/u/fc386',
            'x25519_pk': b64uEncode(srvXPkBytes),
            'priority': 1,
          },
        ],
      });
      final bootSig = (await ed25519.sign(
        [...utf8.encode('HYFC-BOOT-v1\x00'), ...bootJson],
        keyPair: edKp,
      )).bytes;
      final bootEncKey = await hkdf.deriveKey(
        secretKey: SecretKey(bootKey),
        nonce: utf8.encode('HYFC-BOOT-SALT-v1'),
        info: utf8.encode('HYFC-BOOT-AEAD-v1'),
      );
      final bootNonce = randomSecureBytes(12);
      final bootBox = await aead.encrypt(
        [...bootSig, ...bootJson],
        secretKey: bootEncKey,
        nonce: bootNonce,
        aad: utf8.encode('HYFC-BOOT-v1'),
      );
      final bootWire =
          'v1.${b64uEncode([...bootNonce, ...bootBox.cipherText, ...bootBox.mac.bytes])}';

      var tamper = false;
      final dio = Dio()
        ..httpClientAdapter = _FakeAdapter((options) async {
          if (options.uri.path.contains('fc-boot.txt')) {
            return ResponseBody.fromString(bootWire, 200);
          }
          final reqMap = Map<String, dynamic>.from(options.data as Map);
          final cliEpk = b64uDecode(reqMap['epk'] as String, expectedLen: 32);
          final reqNonce = b64uDecode(reqMap['n'] as String, expectedLen: 12);
          final reqCt = b64uDecode(reqMap['ct'] as String);
          final shared = await x25519.sharedSecretKey(
            keyPair: srvXKp,
            remotePublicKey: SimplePublicKey(cliEpk, type: KeyPairType.x25519),
          );
          final salt = [...cliEpk, ...srvXPkBytes];
          final reqKey = await hkdf.deriveKey(
            secretKey: shared,
            nonce: salt,
            info: utf8.encode('HYFC-REQ-v1'),
          );
          final respKey = await hkdf.deriveKey(
            secretKey: shared,
            nonce: salt,
            info: utf8.encode('HYFC-RESP-v1'),
          );
          final split = reqCt.length - 16;
          final reqPlain = await aead.decrypt(
            SecretBox(
              reqCt.sublist(0, split),
              nonce: reqNonce,
              mac: Mac(reqCt.sublist(split)),
            ),
            secretKey: reqKey,
            aad: [...hyfcCheckReqAadPrefix, ...cliEpk],
          );
          final reqPayload = jsonDecode(utf8.decode(reqPlain)) as Map;
          final manifestJson = canonicalJsonBytes({
            'v': 1,
            'rid': reqPayload['rid'],
            'ts': nowSec,
            'channel': 'stable',
            'release': null,
            'policy': {
              'schema': 1,
              'rev': 5,
              'updated_at': nowSec,
              'settings': {'delay_test_timeout': 1000, 'unified_delay': true},
              'notice': {'id': 'p5', 'message': 'Encrypted policy ok', 'level': 'info'},
            },
          });
          final sig = Uint8List.fromList(
            (await ed25519.sign(
              [...utf8.encode('HYFC-MANIFEST-v1\x00'), ...manifestJson],
              keyPair: edKp,
            )).bytes,
          );
          if (tamper) {
            sig[0] ^= 0xff;
          }
          final respNonce = randomSecureBytes(12);
          final respBox = await aead.encrypt(
            [...sig, ...manifestJson],
            secretKey: respKey,
            nonce: respNonce,
            aad: [...utf8.encode('HYFC-CHECK-RESP-v1\x00'), ...cliEpk, ...reqNonce],
          );
          return ResponseBody.fromString(
            jsonEncode({
              'v': 1,
              'n': b64uEncode(respNonce),
              'ct': b64uEncode([...respBox.cipherText, ...respBox.mac.bytes]),
            }),
            200,
            headers: {
              Headers.contentTypeHeader: ['application/json'],
            },
          );
        });
      addTearDown(dio.close);

      final client = HuyunUpdateClient(
        dio: dio,
        ed25519PublicKeyB64: b64uEncode(edPkBytes),
        bootstrapKeyB64: b64uEncode(bootKey),
        dohResolvers: const [],
        fallbackMirrors: const ['https://docs.huyun.icu/mirror/fc-boot.txt'],
        clock: () =>
            DateTime.fromMillisecondsSinceEpoch(nowSec * 1000, isUtc: true),
      );

      final rel = await client.fetchReleaseManifest(
        UpdateChannel.stable,
        installedVersion: '0.9.9',
      );
      expect(rel, isNull);
      expect(client.lastPolicy, isNotNull);
      expect(client.lastPolicy!.rev, 5);
      expect(client.lastPolicy!.delayTestTimeout, 1000);
      expect(client.lastPolicy!.notice?.id, 'p5');

      tamper = true;
      await expectLater(
        client.fetchReleaseManifest(
          UpdateChannel.stable,
          installedVersion: '0.9.9',
        ),
        throwsA(isA<HyfcCryptoException>()),
      );
    });
  });
}

class _FakeAdapter implements HttpClientAdapter {
  _FakeAdapter(this._handler);

  final Future<ResponseBody> Function(RequestOptions options) _handler;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) => _handler(options);

  @override
  void close({bool force = false}) {}
}
