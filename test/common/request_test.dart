import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:fl_clash/common/constant.dart';
import 'package:fl_clash/common/exception.dart';
import 'package:fl_clash/common/huyun_update_client.dart';
import 'package:fl_clash/common/request.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:flutter_test/flutter_test.dart';

class _StalledHttpClient extends Fake implements HttpClient {
  @override
  Duration? connectionTimeout;

  @override
  String Function(Uri url)? findProxy;

  @override
  bool Function(X509Certificate cert, String host, int port)?
  badCertificateCallback;

  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) =>
      Completer<HttpClientRequest>().future;
}

class _FakeUpdateClient extends HuyunUpdateClient {
  _FakeUpdateClient({this.manifest, this.downloadResult}) : super(dio: Dio());

  final HuyunReleaseManifest? manifest;
  final String? downloadResult;

  @override
  Future<HuyunReleaseManifest?> fetchReleaseManifest(
    UpdateChannel channel, {
    required String installedVersion,
    CancelToken? cancelToken,
  }) async => manifest;

  @override
  Future<String> downloadEncryptedAsset({
    required String tag,
    required String name,
    required String directory,
    required UpdateChannel channel,
    required String installedVersion,
    ProgressCallback? onReceiveProgress,
    CancelToken? cancelToken,
  }) async {
    if (downloadResult == null) {
      throw ReleaseFileMissingException(name);
    }
    return downloadResult!;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test(
    'rejects plaintext http subscription downloads before connecting',
    () async {
      await expectLater(
        request.getTextResponseForUrl('http://example.com/sub.yaml'),
        throwsA(
          isA<DioException>().having(
            (e) => e.type,
            'type',
            DioExceptionType.badCertificate,
          ),
        ),
      );
      await expectLater(
        request.getFileResponseForUrl('http://example.com/sub.yaml'),
        throwsA(
          isA<DioException>().having(
            (e) => e.type,
            'type',
            DioExceptionType.badCertificate,
          ),
        ),
      );
    },
  );

  test(
    'getTextResponseForUrl propagates the typed DioException on https',
    () async {
      await expectLater(
        request.getTextResponseForUrl('https://127.0.0.1/anything'),
        throwsA(
          isA<DioException>().having(
            (e) => e.type,
            'type',
            DioExceptionType.badResponse,
          ),
        ),
      );
    },
  );

  test(
    'getFileResponseForUrl propagates the typed DioException on https',
    () async {
      await expectLater(
        request.getFileResponseForUrl('https://127.0.0.1/anything'),
        throwsA(
          isA<DioException>().having(
            (e) => e.type,
            'type',
            DioExceptionType.badResponse,
          ),
        ),
      );
    },
  );

  group('encrypted update delegation', () {
    HuyunReleaseManifest sampleManifest(String tag) => HuyunReleaseManifest(
      tagName: tag,
      prerelease: tag.contains('-'),
      body: 'notes',
      publishedAt: '2026-12-18T00:00:00Z',
      assets: const {},
      endpoint: HuyunUpdateEndpoint(
        baseUri: Uri.https('198.51.100.10:60000'),
        path: '/u/fc386',
        x25519PublicKey: Uint8List(32),
        priority: 1,
      ),
    );

    test(
      'checkForUpdate returns newer release and null when current',
      () async {
        final client = Request()
          ..updateClient = _FakeUpdateClient(
            manifest: sampleManifest('v0.9.8'),
          );

        final newer = await client.checkForUpdate(
          UpdateChannel.stable,
          installedVersion: '0.9.7',
        );
        expect(newer?['tag_name'], 'v0.9.8');

        final same = await client.checkForUpdate(
          UpdateChannel.stable,
          installedVersion: '0.9.8',
        );
        expect(same, isNull);
      },
    );

    test(
      'newestRelease throws when channel has no published release',
      () async {
        final client = Request()..updateClient = _FakeUpdateClient();
        await expectLater(
          client.newestRelease(UpdateChannel.stable),
          throwsFormatException,
        );
      },
    );

    test('downloadVerifiedRelease delegates to encrypted client', () async {
      final client = Request()
        ..updateClient = _FakeUpdateClient(downloadResult: '/tmp/app.apk');
      final path = await client.downloadVerifiedRelease(
        tag: 'v0.9.8',
        name: 'FlClash-0.9.8-android-arm64.apk',
        directory: '/tmp',
      );
      expect(path, '/tmp/app.apk');
    });
    test('rejects plaintext external http subscriptions', () async {
      await expectLater(
        Request().getTextResponseForUrl('http://example.com/sub.yaml'),
        throwsA(
          isA<DioException>().having(
            (e) => e.type,
            'type',
            DioExceptionType.badCertificate,
          ),
        ),
      );
    });
  });

  group('downloadTarget', () {
    test('sends a URL without credentials unchanged', () {
      final target = downloadTarget('https://example.com/a.yaml?x=1');

      expect(target.uri.toString(), 'https://example.com/a.yaml?x=1');
      expect(target.headers, isEmpty);
    });

    test('moves decoded credentials into the Authorization header', () {
      for (final url in [
        'https://me@mail.com:p:w@dav.example.com/dav/a.yaml',
        'https://me%40mail.com:p%3Aw@dav.example.com/dav/a.yaml',
      ]) {
        final target = downloadTarget(url);

        expect(target.uri.toString(), 'https://dav.example.com/dav/a.yaml');
        expect(
          target.headers[HttpHeaders.authorizationHeader],
          'Basic ${base64.encode(utf8.encode('me@mail.com:p:w'))}',
        );
      }
    });

    test('keeps credentials whose escapes do not decode as they are', () {
      for (final userInfo in ['me:p%', 'me:p%FF']) {
        final target = downloadTarget('https://$userInfo@dav.example.com/a');

        expect(
          target.headers[HttpHeaders.authorizationHeader],
          'Basic ${base64.encode(utf8.encode(userInfo))}',
        );
      }
    });
  });

  group('decompressUnlabeled', () {
    final yaml = utf8.encode('proxies: []\n');

    test('inflates a gzip or zlib body that arrived unlabeled', () {
      for (final codec in [gzip, zlib]) {
        final body = Uint8List.fromList(codec.encode(yaml));

        expect(decompressUnlabeled(body), yaml);
      }
    });

    test('leaves a plain body untouched', () {
      final body = Uint8List.fromList(yaml);

      expect(decompressUnlabeled(body), same(body));
    });

    test('keeps a body that only starts like gzip', () {
      final body = Uint8List.fromList([0x1f, 0x8b, 1, 2, 3]);

      expect(decompressUnlabeled(body), same(body));
    });

    Uint8List compressedZeros(int length) =>
        Uint8List.fromList(gzip.encode(Uint8List(length)));

    test('inflates a payload as large as a download may be', () {
      final body = compressedZeros(maxSubscriptionDownloadBytes);

      expect(
        decompressUnlabeled(body),
        hasLength(maxSubscriptionDownloadBytes),
      );
    });

    test('rejects a payload that inflates past the limit', () {
      final body = compressedZeros(maxSubscriptionDownloadBytes + 1);

      expect(() => decompressUnlabeled(body), throwsFormatException);
    });
  });

  testWidgets('a stalled download fails at the shared download deadline', (
    tester,
  ) async {
    late final Future<Response<String>> pending;
    HttpOverrides.runZoned(() {
      pending = Request().getTextResponseForUrl('https://127.0.0.1/stalled');
    }, createHttpClient: (_) => _StalledHttpClient());
    var settled = false;
    final outcome = expectLater(
      pending.whenComplete(() => settled = true),
      throwsA(
        isA<DioException>().having(
          (e) => e.type,
          'type',
          DioExceptionType.receiveTimeout,
        ),
      ),
    );

    await tester.pump(downloadTimeoutDuration - const Duration(seconds: 1));
    expect(settled, isFalse);
    await tester.pump(const Duration(seconds: 1));
    await outcome;
  });
}
