import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:fl_clash/common/app_update.dart';
import 'package:fl_clash/common/constant.dart';
import 'package:fl_clash/common/exception.dart';
import 'package:fl_clash/common/headers.dart';
import 'package:fl_clash/common/huyun_remote_policy.dart';
import 'package:fl_clash/common/huyun_update_client.dart';
import 'package:fl_clash/common/print.dart';
import 'package:fl_clash/common/release_version.dart';
import 'package:fl_clash/common/string.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;

class Request {
  static const _maxRedirects = 5;

  late final Dio dio;
  late final Dio _clashDio;

  /// Refuses an untrusted certificate even if TLS checks are toggled, because
  /// updates are installed with elevated privileges.
  @visibleForTesting
  late final Dio releaseDio;

  @visibleForTesting
  late HuyunUpdateClient updateClient;

  String Function(Uri uri)? _proxyFor;
  String Function()? _userAgent;

  void attach({
    required String Function(Uri uri) proxyFor,
    required String Function() userAgent,
  }) {
    _proxyFor = proxyFor;
    _userAgent = userAgent;
  }

  Request() {
    dio = Dio(BaseOptions(headers: {'User-Agent': browserUa}));
    dio.httpClientAdapter = _OverridesAwareAdapter(_verifyingClient);
    _clashDio = Dio();
    _clashDio.httpClientAdapter = _OverridesAwareAdapter(() {
      final client = _verifyingClient();
      client.findProxy = (Uri uri) {
        if (_userAgent case final userAgent?) {
          client.userAgent = userAgent();
        }
        return _findProxy(uri);
      };
      return client;
    });
    releaseDio = Dio(BaseOptions(headers: {'User-Agent': browserUa}));
    releaseDio.httpClientAdapter = _OverridesAwareAdapter(_verifyingClient);
    updateClient = HuyunUpdateClient(dio: releaseDio);
  }

  HttpClient _verifyingClient() => HttpClient()
    ..badCertificateCallback = ((_, _, _) => false)
    ..findProxy = _findProxy;

  String _findProxy(Uri uri) => _proxyFor?.call(uri) ?? 'DIRECT';

  static bool _isLoopbackHost(String host) {
    final normalized = host.toLowerCase();
    return normalized == 'localhost' ||
        normalized == '127.0.0.1' ||
        normalized == '::1';
  }

  void _requireHttps(Uri uri, String rawUrl, {bool allowLoopback = false}) {
    final scheme = uri.scheme.toLowerCase();
    if (scheme == 'https') {
      return;
    }
    if (allowLoopback && scheme == 'http' && _isLoopbackHost(uri.host)) {
      return;
    }
    throw DioException.badCertificate(
      requestOptions: RequestOptions(path: rawUrl),
      error: const MessageException('HTTPS is required'),
    );
  }

  Future<Response<T>> _download<T>(
    String url,
    ResponseType responseType,
  ) async {
    final target = downloadTarget(url);
    _requireHttps(target.uri, url, allowLoopback: true);
    final cancelToken = CancelToken();
    var currentUri = target.uri;
    final headers = Map<String, Object>.from(target.headers);
    final deadline = DateTime.now().add(downloadTimeoutDuration);

    for (var hop = 0; hop <= _maxRedirects; hop++) {
      final remaining = deadline.difference(DateTime.now());
      if (remaining <= Duration.zero) {
        throw DioException.receiveTimeout(
          timeout: downloadTimeoutDuration,
          requestOptions: RequestOptions(path: url),
        );
      }
      final response = await _clashDio
          .getUri<T>(
            currentUri,
            options: Options(
              responseType: responseType,
              headers: headers,
              followRedirects: false,
              validateStatus: (status) =>
                  status != null && status >= 200 && status < 400,
            ),
            cancelToken: cancelToken,
            onReceiveProgress: (received, total) {
              if (received > maxSubscriptionDownloadBytes ||
                  total > maxSubscriptionDownloadBytes) {
                cancelToken.cancel('response exceeds download size limit');
              }
            },
          )
          .timeout(
            remaining,
            onTimeout: () {
              cancelToken.cancel();
              throw DioException.receiveTimeout(
                timeout: downloadTimeoutDuration,
                requestOptions: RequestOptions(path: url),
              );
            },
          );
      final status = response.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        final location = response.headers.firstValue(
          HttpHeaders.locationHeader,
        );
        if (location == null || location.isEmpty || hop == _maxRedirects) {
          throw DioException.badResponse(
            statusCode: status,
            requestOptions: response.requestOptions,
            response: response,
          );
        }
        final next = currentUri.resolve(location);
        _requireHttps(
          next,
          url,
          allowLoopback:
              currentUri.scheme.toLowerCase() == 'http' &&
              _isLoopbackHost(currentUri.host),
        );
        if (next.origin != currentUri.origin) {
          headers.remove(HttpHeaders.authorizationHeader);
        }
        currentUri = next;
        continue;
      }
      return response;
    }
    throw DioException.receiveTimeout(
      timeout: downloadTimeoutDuration,
      requestOptions: RequestOptions(path: url),
    );
  }

  Future<Response<Uint8List>> getFileResponseForUrl(String url) async =>
      _download<Uint8List>(url, ResponseType.bytes);

  Future<Response<String>> getTextResponseForUrl(String url) async {
    try {
      return await _download<String>(url, ResponseType.plain);
    } catch (e) {
      commonPrint.log(
        'getTextResponseForUrl error ${compactError(e)}',
        logLevel: LogLevel.warning,
      );
      rethrow;
    }
  }

  HuyunRemotePolicy? get latestRemotePolicy => updateClient.lastPolicy;

  Future<HuyunRemotePolicy?> fetchRemotePolicy(
    UpdateChannel channel, {
    required String installedVersion,
  }) async {
    await updateClient.fetchReleaseManifest(
      channel,
      installedVersion: installedVersion,
    );
    return updateClient.lastPolicy;
  }

  Future<Map<String, dynamic>?> checkForUpdate(
    UpdateChannel channel, {
    required String installedVersion,
  }) async {
    final manifest = await updateClient.fetchReleaseManifest(
      channel,
      installedVersion: installedVersion,
    );
    if (manifest == null) return null;
    final remote = ReleaseVersion.tryParse(manifest.tagName);
    final installed = installedReleaseVersion(installedVersion);
    return remote != null && remote > installed
        ? manifest.toReleaseMap()
        : null;
  }

  Future<Map<String, dynamic>> newestRelease(
    UpdateChannel channel, {
    String installedVersion = '0.0.0',
  }) async {
    final manifest = await updateClient.fetchReleaseManifest(
      channel,
      installedVersion: installedVersion,
    );
    if (manifest == null) {
      throw const FormatException('No release available');
    }
    return manifest.toReleaseMap();
  }

  Future<String> downloadVerifiedRelease({
    required String tag,
    required String name,
    required String directory,
    UpdateChannel channel = UpdateChannel.stable,
    String installedVersion = '0.0.0',
    ProgressCallback? onReceiveProgress,
    CancelToken? cancelToken,
  }) async {
    return updateClient.downloadEncryptedAsset(
      tag: tag,
      name: name,
      directory: directory,
      channel: channel,
      installedVersion: installedVersion,
      onReceiveProgress: onReceiveProgress,
      cancelToken: cancelToken,
    );
  }
}

final request = Request();

class _OverridesAwareAdapter implements HttpClientAdapter {
  _OverridesAwareAdapter([this._createHttpClient]);

  final HttpClient Function()? _createHttpClient;
  HttpOverrides? _overrides;
  IOHttpClientAdapter? _inner;
  var _closed = false;

  IOHttpClientAdapter _adapter() {
    final current = HttpOverrides.current;
    final existing = _inner;
    if (existing != null && identical(_overrides, current)) {
      return existing;
    }
    existing?.close();
    _overrides = current;
    return _inner = IOHttpClientAdapter(createHttpClient: _createHttpClient);
  }

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) {
    if (_closed) {
      throw StateError(
        "Can't establish connection after the adapter was closed.",
      );
    }
    return _adapter().fetch(options, requestStream, cancelFuture);
  }

  @override
  void close({bool force = false}) {
    _closed = true;
    _inner?.close(force: force);
    _inner = null;
  }
}

const maxSubscriptionDownloadBytes = 128 * 1024 * 1024;

final class _DecompressionOverflow implements Exception {
  const _DecompressionOverflow();
}

final class _BoundedBytesSink implements Sink<List<int>> {
  _BoundedBytesSink(this.maxBytes);

  final int maxBytes;
  final BytesBuilder _builder = BytesBuilder(copy: false);

  Uint8List takeBytes() => _builder.takeBytes();

  @override
  void add(List<int> data) {
    if (_builder.length + data.length > maxBytes) {
      throw const _DecompressionOverflow();
    }
    _builder.add(data);
  }

  @override
  void close() {}
}

/// Some subscription servers send a gzip or zlib body without saying so in
/// Content-Encoding, which is the only signal dart:io decompresses on.
Uint8List decompressUnlabeled(Uint8List bytes) {
  final codec = switch (bytes) {
    [0x1f, 0x8b, ...] => gzip,
    [0x78, final flags, ...] when (0x78 << 8 | flags) % 31 == 0 => zlib,
    _ => null,
  };
  if (codec == null) {
    return bytes;
  }
  final sink = _BoundedBytesSink(maxSubscriptionDownloadBytes);
  try {
    codec.decoder.startChunkedConversion(sink)
      ..add(bytes)
      ..close();
    return sink.takeBytes();
  } on _DecompressionOverflow {
    throw const FormatException('Decompressed payload is too large');
  } on FormatException {
    return bytes;
  }
}

/// dart:io turns [Uri.userInfo] into Basic credentials still percent-encoded.
@visibleForTesting
({Uri uri, Map<String, Object> headers}) downloadTarget(String url) {
  final uri = url.webUri ?? Uri.parse(url);
  if (uri.userInfo.isEmpty) {
    return (uri: uri, headers: const {});
  }
  final credentials = uri.userInfo.split(':').map(_decodeUserInfo).join(':');
  return (
    uri: uri.replace(userInfo: ''),
    headers: {
      HttpHeaders.authorizationHeader:
          'Basic ${base64.encode(utf8.encode(credentials))}',
    },
  );
}

String? _tryDecodeComponent(String value) {
  try {
    return Uri.decodeComponent(value);
  } on ArgumentError {
    return null;
  } on FormatException {
    return null;
  }
}

String _decodeUserInfo(String value) => _tryDecodeComponent(value) ?? value;

String? getFileNameForDisposition(String? disposition) {
  if (disposition == null) return null;
  final Map<String, String?> parameters;
  try {
    parameters = HeaderValue.parse(disposition).parameters;
  } on HttpException {
    return null;
  }
  final fileNamePointKey = parameters.keys.firstWhere(
    (key) => key == 'filename*',
    orElse: () => '',
  );
  if (fileNamePointKey.isNotEmpty) {
    final res = parameters[fileNamePointKey]?.split("''") ?? [];
    final decoded = res.length >= 2 ? _tryDecodeComponent(res[1]) : null;
    if (decoded != null) {
      return decoded;
    }
  }
  final fileNameKey = parameters.keys.firstWhere(
    (key) => key == 'filename',
    orElse: () => '',
  );
  if (fileNameKey.isEmpty) return null;
  return parameters[fileNameKey];
}
