import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';
import 'package:fl_clash/common/exception.dart';
import 'package:fl_clash/common/huyun_remote_policy.dart';
import 'package:fl_clash/common/huyun_update_crypto.dart';
import 'package:fl_clash/common/print.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:path/path.dart' show join;

const huyunUpdateAppId = 'com.a7976dbk.a386yh';
const huyunBootstrapDnsName = '_meta1.huyun.icu';
const huyunBootstrapDnsNames = <String>['_meta1.huyun.icu', '_meta2.huyun.icu'];

const huyunBootstrapDohResolvers = <String>[
  'https://dns.alidns.com/resolve',
  'https://doh.pub/resolve',
  'https://cloudflare-dns.com/dns-query',
  'https://dns.google/resolve',
];

const huyunBootstrapFallbackMirrors = <String>[
  'https://docs.huyun.icu/mirror/fc-boot.txt',
  'https://docs.huyun.top/mirror/fc-boot.txt',
  'https://docs.huyun.ink/mirror/fc-boot.txt',
  'https://docs.huyun.org/mirror/fc-boot.txt',
  'https://docs.huyun.xyz/mirror/fc-boot.txt',
];

const huyunUpdateEd25519PublicKey = String.fromEnvironment(
  'HYFC_ED25519_PK',
  defaultValue: 'dSjDpmbATHjM08rXKxv7RqI9ypSWYkDd58mhH7oJdpE',
);

const huyunBootstrapKey = String.fromEnvironment(
  'HYFC_BOOT_KEY',
  defaultValue: 'Qt_Wx_AOgsMsHqKsVYIcQWnbNA_lZmo-AFGTnylr34I',
);

const _clockSkewSeconds = 600;
const _bootstrapTimeout = Duration(seconds: 8);
const _checkTimeout = Duration(seconds: 15);
const _maxBootstrapBytes = 16384;

final class HuyunUpdateEndpoint {
  const HuyunUpdateEndpoint({
    required this.baseUri,
    required this.path,
    required this.x25519PublicKey,
    required this.priority,
  });

  final Uri baseUri;
  final String path;
  final Uint8List x25519PublicKey;
  final int priority;

  Uri endpointUri(String action) {
    final normalized = path.endsWith('/')
        ? path.substring(0, path.length - 1)
        : path;
    return baseUri.replace(path: '$normalized/$action');
  }
}

final class HuyunBootstrapConfig {
  const HuyunBootstrapConfig({
    required this.seq,
    required this.iat,
    required this.exp,
    required this.endpoints,
  });

  final int seq;
  final int iat;
  final int exp;
  final List<HuyunUpdateEndpoint> endpoints;
}

final class HuyunReleaseAsset {
  const HuyunReleaseAsset({
    required this.name,
    required this.size,
    required this.sha256,
    required this.token,
  });

  final String name;
  final int size;
  final String sha256;
  final String token;
}

final class HuyunReleaseManifest {
  const HuyunReleaseManifest({
    required this.tagName,
    required this.prerelease,
    required this.body,
    required this.publishedAt,
    required this.assets,
    required this.endpoint,
  });

  final String tagName;
  final bool prerelease;
  final String body;
  final String publishedAt;
  final Map<String, HuyunReleaseAsset> assets;
  final HuyunUpdateEndpoint endpoint;

  Map<String, dynamic> toReleaseMap() => {
    'tag_name': tagName,
    'prerelease': prerelease,
    'body': body,
    'published_at': publishedAt,
  };
}

class HuyunUpdateClient {
  HuyunUpdateClient({
    required this.dio,
    String? ed25519PublicKeyB64,
    String? bootstrapKeyB64,
    this.appId = huyunUpdateAppId,
    String? bootstrapDnsName,
    List<String>? bootstrapDnsNames,
    this.dohResolvers = huyunBootstrapDohResolvers,
    this.fallbackMirrors = huyunBootstrapFallbackMirrors,
    DateTime Function()? clock,
  }) : _ed25519PublicKeyB64 =
           ed25519PublicKeyB64 ?? huyunUpdateEd25519PublicKey,
       _bootstrapKeyB64 = bootstrapKeyB64 ?? huyunBootstrapKey,
       bootstrapDnsNames =
           bootstrapDnsNames ??
           (bootstrapDnsName != null
               ? <String>[bootstrapDnsName]
               : huyunBootstrapDnsNames),
       _clock = clock ?? DateTime.now;

  final Dio dio;
  final String _ed25519PublicKeyB64;
  final String _bootstrapKeyB64;
  final String appId;
  final List<String> bootstrapDnsNames;
  final List<String> dohResolvers;
  final List<String> fallbackMirrors;
  final DateTime Function() _clock;

  final Map<String, HuyunReleaseManifest> _cachedManifests = {};
  HuyunRemotePolicy? _lastPolicy;

  HuyunRemotePolicy? get lastPolicy => _lastPolicy;

  Uint8List _ed25519Pk() =>
      b64uDecode(_ed25519PublicKeyB64, expectedLen: hyfcKeyLen);

  Uint8List _bootKey() => b64uDecode(_bootstrapKeyB64, expectedLen: hyfcKeyLen);

  int _nowSeconds() => _clock().toUtc().millisecondsSinceEpoch ~/ 1000;

  Future<HuyunBootstrapConfig> resolveBootstrap({
    CancelToken? cancelToken,
  }) async {
    final edPk = _ed25519Pk();
    final bootKey = _bootKey();
    HuyunBootstrapConfig? best;
    Object? lastError;

    for (final resolver in dohResolvers) {
      final found = <HuyunBootstrapConfig>[];
      for (final dnsName in bootstrapDnsNames) {
        try {
          final wire = await _fetchDohBootstrap(resolver, dnsName, cancelToken);
          found.add(await _parseAndValidateBootstrap(wire, edPk, bootKey));
        } catch (error) {
          lastError = error;
          commonPrint.log(
            'DoH bootstrap $resolver ($dnsName) failed: ${compactError(error)}',
            logLevel: LogLevel.warning,
          );
        }
      }
      if (found.isNotEmpty) {
        best = _mergeBootstraps(found);
        break;
      }
    }

    if (best != null) {
      return best;
    }

    for (final mirror in fallbackMirrors) {
      try {
        final wire = await _fetchMirrorBootstrap(mirror, cancelToken);
        final parsed = await _parseAndValidateBootstrap(wire, edPk, bootKey);
        if (best == null || parsed.seq > best.seq) {
          best = parsed;
        }
        break;
      } catch (error) {
        lastError = error;
        commonPrint.log(
          'Mirror bootstrap $mirror failed: ${compactError(error)}',
          logLevel: LogLevel.warning,
        );
      }
    }

    if (best == null) {
      if (lastError is Exception) {
        throw lastError;
      }
      if (lastError is Error) {
        throw lastError;
      }
      throw const FormatException('No valid update bootstrap');
    }
    return best;
  }

  static HuyunBootstrapConfig _mergeBootstraps(
    List<HuyunBootstrapConfig> items,
  ) {
    items.sort((a, b) => b.seq.compareTo(a.seq));
    final primary = items.first;
    final seen = <String>{};
    final merged = <HuyunUpdateEndpoint>[];
    for (final item in items) {
      for (final endpoint in item.endpoints) {
        final key = '${endpoint.baseUri}|${endpoint.path}';
        if (seen.add(key)) {
          merged.add(endpoint);
        }
      }
    }
    return HuyunBootstrapConfig(
      seq: primary.seq,
      iat: primary.iat,
      exp: primary.exp,
      endpoints: merged,
    );
  }

  Future<String> _fetchDohBootstrap(
    String resolverUrl,
    String dnsName,
    CancelToken? cancelToken,
  ) async {
    final base = Uri.parse(resolverUrl);
    if (base.scheme != 'https') {
      throw const HyfcCryptoException('DoH resolver must use HTTPS');
    }
    final uri = base.replace(queryParameters: {'name': dnsName, 'type': '16'});
    final response = await dio
        .getUri<String>(
          uri,
          cancelToken: cancelToken,
          options: Options(
            responseType: ResponseType.plain,
            followRedirects: false,
            headers: const {'Accept': 'application/dns-json'},
            validateStatus: (status) => status == HttpStatus.ok,
          ),
        )
        .timeout(_bootstrapTimeout);
    final raw = response.data ?? '';
    if (raw.length > _maxBootstrapBytes) {
      throw const HyfcCryptoException('DoH response too large');
    }
    final decoded = jsonDecode(raw);
    if (decoded is! Map<String, dynamic>) {
      throw const HyfcCryptoException('invalid DoH JSON');
    }
    final answers = decoded['Answer'];
    if (answers is! List) {
      throw const HyfcCryptoException('missing DoH Answer');
    }
    final txtRecords = <String>[];
    for (final entry in answers) {
      if (entry is Map && entry['type'] == 16 && entry['data'] is String) {
        txtRecords.add(_unescapeDnsTxt(entry['data'] as String));
      }
    }
    return joinBootstrapTxtRecords(txtRecords);
  }

  Future<String> _fetchMirrorBootstrap(
    String mirrorUrl,
    CancelToken? cancelToken,
  ) async {
    final uri = Uri.parse(mirrorUrl);
    if (uri.scheme != 'https') {
      throw const HyfcCryptoException('bootstrap mirror must use HTTPS');
    }
    final response = await dio
        .getUri<String>(
          uri,
          cancelToken: cancelToken,
          options: Options(
            responseType: ResponseType.plain,
            followRedirects: false,
            validateStatus: (status) => status == HttpStatus.ok,
          ),
        )
        .timeout(_bootstrapTimeout);
    final raw = (response.data ?? '').trim();
    if (raw.isEmpty || raw.length > _maxBootstrapBytes) {
      throw const HyfcCryptoException('mirror bootstrap invalid length');
    }
    if (raw.startsWith('v1.')) {
      return raw;
    }
    return joinBootstrapTxtRecords(const LineSplitter().convert(raw));
  }

  Future<HuyunBootstrapConfig> _parseAndValidateBootstrap(
    String wireBlob,
    Uint8List edPk,
    Uint8List bootKey,
  ) async {
    final map = await openBootstrapEnvelope(
      wireBlob: wireBlob,
      ed25519PublicKey: edPk,
      bootstrapKey: bootKey,
    );
    if (map['v'] != hyfcProtocolVersion) {
      throw const HyfcCryptoException('unsupported bootstrap version');
    }
    final seq = map['seq'];
    final iat = map['iat'];
    final exp = map['exp'];
    if (seq is! int || seq < 1 || iat is! int || exp is! int) {
      throw const HyfcCryptoException('invalid bootstrap timestamps');
    }
    final now = _nowSeconds();
    if (now > exp || iat > now + 86400) {
      throw const HyfcCryptoException('bootstrap expired or not yet valid');
    }
    final rawEndpoints = map['endpoints'];
    if (rawEndpoints is! List || rawEndpoints.isEmpty) {
      throw const HyfcCryptoException('bootstrap contains no endpoints');
    }
    final endpoints = <HuyunUpdateEndpoint>[];
    for (final item in rawEndpoints) {
      if (item is! Map) continue;
      final baseStr = item['base'];
      final pathStr = item['path'];
      final pkStr = item['x25519_pk'];
      final priority = item['priority'] is int ? item['priority'] as int : 100;
      if (baseStr is! String || pathStr is! String || pkStr is! String) {
        continue;
      }
      final baseUri = Uri.tryParse(baseStr);
      if (baseUri == null ||
          baseUri.scheme != 'https' ||
          baseUri.host.isEmpty ||
          !pathStr.startsWith('/')) {
        continue;
      }
      final xPk = b64uDecode(pkStr, expectedLen: hyfcKeyLen);
      endpoints.add(
        HuyunUpdateEndpoint(
          baseUri: baseUri,
          path: pathStr,
          x25519PublicKey: xPk,
          priority: priority,
        ),
      );
    }
    if (endpoints.isEmpty) {
      throw const HyfcCryptoException('no valid HTTPS update endpoints');
    }
    endpoints.sort((a, b) => a.priority.compareTo(b.priority));
    return HuyunBootstrapConfig(
      seq: seq,
      iat: iat,
      exp: exp,
      endpoints: endpoints,
    );
  }

  Future<HuyunReleaseManifest?> fetchReleaseManifest(
    UpdateChannel channel, {
    required String installedVersion,
    CancelToken? cancelToken,
  }) async {
    final bootstrap = await resolveBootstrap(cancelToken: cancelToken);
    final edPk = _ed25519Pk();
    Object? lastError;

    for (final endpoint in bootstrap.endpoints) {
      try {
        final manifest = await _queryEndpointManifest(
          endpoint: endpoint,
          edPk: edPk,
          channel: channel,
          installedVersion: installedVersion,
          cancelToken: cancelToken,
        );
        if (manifest != null) {
          _cachedManifests[manifest.tagName] = manifest;
        }
        return manifest;
      } catch (error) {
        lastError = error;
        commonPrint.log(
          'Encrypted update check failed on ${endpoint.baseUri}: '
          '${compactError(error)}',
          logLevel: LogLevel.warning,
        );
      }
    }
    if (lastError is Exception) {
      throw lastError;
    }
    if (lastError is Error) {
      throw lastError;
    }
    throw const FormatException('All update endpoints failed');
  }

  Future<HuyunReleaseManifest?> _queryEndpointManifest({
    required HuyunUpdateEndpoint endpoint,
    required Uint8List edPk,
    required UpdateChannel channel,
    required String installedVersion,
    CancelToken? cancelToken,
  }) async {
    final rid = randomHexId(16);
    final now = _nowSeconds();
    final sealed = await sealClientRequest(
      payload: {
        'v': hyfcProtocolVersion,
        'ts': now,
        'rid': rid,
        'channel': channel.name,
        'app_id': appId,
        'current_version': installedVersion,
      },
      serverX25519PublicKey: endpoint.x25519PublicKey,
      aadPrefix: hyfcCheckReqAadPrefix,
    );
    final response = await dio
        .postUri<Map<String, dynamic>>(
          endpoint.endpointUri('check'),
          data: sealed.envelope,
          cancelToken: cancelToken,
          options: Options(
            contentType: Headers.jsonContentType,
            responseType: ResponseType.json,
            followRedirects: false,
            validateStatus: (status) => status == HttpStatus.ok,
          ),
        )
        .timeout(_checkTimeout);
    final body = response.data;
    if (body == null) {
      throw const HyfcCryptoException('empty encrypted check response');
    }
    final manifest = await openServerResponse(
      envelope: body,
      ed25519PublicKey: edPk,
      respKey: sealed.respKey,
      clientEpk: sealed.clientEpk,
      reqNonce: sealed.reqNonce,
    );
    if (manifest['v'] != hyfcProtocolVersion || manifest['rid'] != rid) {
      throw const HyfcCryptoException('manifest response binding mismatch');
    }
    final respTs = manifest['ts'];
    if (respTs is! int || (_nowSeconds() - respTs).abs() > _clockSkewSeconds) {
      throw const HyfcCryptoException('manifest timestamp out of window');
    }
    _lastPolicy = HuyunRemotePolicy.tryParse(manifest['policy']);
    final rel = manifest['release'];
    if (rel == null) {
      return null;
    }
    if (rel is! Map<String, dynamic>) {
      throw const HyfcCryptoException('invalid release object');
    }
    return _parseRelease(rel, endpoint);
  }

  HuyunReleaseManifest _parseRelease(
    Map<String, dynamic> rel,
    HuyunUpdateEndpoint endpoint,
  ) {
    final tagName = rel['tag_name'];
    final rawAssets = rel['assets'];
    if (tagName is! String || rawAssets is! Map) {
      throw const HyfcCryptoException('release missing tag or assets');
    }
    final assets = <String, HuyunReleaseAsset>{};
    for (final entry in rawAssets.entries) {
      final name = entry.key.toString();
      final val = entry.value;
      if (val is! Map) continue;
      final size = val['size'];
      final digest = val['sha256'];
      final token = val['token'];
      if (size is int &&
          size >= 0 &&
          digest is String &&
          digest.length == 64 &&
          token is String &&
          token.isNotEmpty) {
        assets[name] = HuyunReleaseAsset(
          name: name,
          size: size,
          sha256: digest.toLowerCase(),
          token: token,
        );
      }
    }
    return HuyunReleaseManifest(
      tagName: tagName,
      prerelease: rel['prerelease'] == true,
      body: rel['body'] is String ? rel['body'] as String : '',
      publishedAt: rel['published_at'] is String
          ? rel['published_at'] as String
          : '',
      assets: assets,
      endpoint: endpoint,
    );
  }

  Future<String> downloadEncryptedAsset({
    required String tag,
    required String name,
    required String directory,
    required UpdateChannel channel,
    required String installedVersion,
    ProgressCallback? onReceiveProgress,
    CancelToken? cancelToken,
  }) async {
    var manifest = _cachedManifests[tag];
    if (manifest == null || !manifest.assets.containsKey(name)) {
      manifest = await fetchReleaseManifest(
        channel,
        installedVersion: installedVersion,
        cancelToken: cancelToken,
      );
    }
    if (manifest == null || manifest.tagName != tag) {
      throw ReleaseFileMissingException(name);
    }
    final asset = manifest.assets[name];
    if (asset == null) {
      throw ReleaseFileMissingException(name);
    }

    final sealed = await sealClientRequest(
      payload: {
        'v': hyfcProtocolVersion,
        'ts': _nowSeconds(),
        'rid': randomHexId(16),
        'app_id': appId,
        'tag': tag,
        'asset': name,
        'token': asset.token,
      },
      serverX25519PublicKey: manifest.endpoint.x25519PublicKey,
      aadPrefix: hyfcDlReqAadPrefix,
    );

    final response = await dio.postUri<ResponseBody>(
      manifest.endpoint.endpointUri('download'),
      data: sealed.envelope,
      cancelToken: cancelToken,
      options: Options(
        contentType: Headers.jsonContentType,
        responseType: ResponseType.stream,
        followRedirects: false,
        validateStatus: (status) => status == HttpStatus.ok,
      ),
    );

    final stream = response.data?.stream;
    if (stream == null) {
      throw ReleaseNotVerifiedException(name);
    }

    final finalPath = join(directory, name);
    final tempPath = '$finalPath.part';
    final tempFile = File(tempPath);
    IOSink? sink;
    try {
      sink = tempFile.openWrite();
      final actualSha = await _decryptWireStreamToSink(
        stream: stream,
        streamKey: sealed.streamKey,
        expectedSize: asset.size,
        sink: sink,
        onReceiveProgress: onReceiveProgress,
        cancelToken: cancelToken,
      );
      await sink.flush();
      await sink.close();
      sink = null;
      if (actualSha != asset.sha256) {
        throw ReleaseNotVerifiedException(name);
      }
      final target = File(finalPath);
      if (target.existsSync()) {
        target.deleteSync();
      }
      await tempFile.rename(finalPath);
      return finalPath;
    } catch (_) {
      await sink?.close();
      if (tempFile.existsSync()) {
        try {
          tempFile.deleteSync();
        } on FileSystemException {
          // Best-effort cleanup of unverified partial file.
        }
      }
      rethrow;
    }
  }

  Future<String> _decryptWireStreamToSink({
    required Stream<Uint8List> stream,
    required Uint8List streamKey,
    required int expectedSize,
    required IOSink sink,
    ProgressCallback? onReceiveProgress,
    CancelToken? cancelToken,
  }) async {
    final buffer = BytesBuilder(copy: false);
    HyfcStreamDecryptor? decryptor;
    final digestSink = _DigestAccumulator();
    final shaSink = sha256.startChunkedConversion(digestSink);

    await for (final chunk in stream) {
      if (cancelToken?.isCancelled == true) {
        throw cancelToken!.cancelError ??
            DioException.requestCancelled(
              requestOptions: RequestOptions(),
              reason: 'cancelled',
            );
      }
      if (chunk.isEmpty) continue;
      buffer.add(chunk);
      final bytes = buffer.takeBytes();
      var offset = 0;

      if (decryptor == null) {
        if (bytes.length < hyfcStreamHeaderLen) {
          buffer.add(bytes);
          continue;
        }
        decryptor = HyfcStreamDecryptor(
          streamKey,
          Uint8List.sublistView(bytes, 0, hyfcStreamHeaderLen),
        );
        if (decryptor.plainSize != expectedSize) {
          throw const HyfcCryptoException('declared stream size mismatch');
        }
        offset = hyfcStreamHeaderLen;
      }

      while (bytes.length - offset >= 5) {
        final frameHdr = ByteData.sublistView(bytes, offset, offset + 5);
        final ctLen = frameHdr.getUint32(0, Endian.big);
        final flag = bytes[offset + 4];
        if (ctLen < hyfcAeadTagLen ||
            ctLen > decryptor.chunkSize + hyfcAeadTagLen) {
          throw const HyfcCryptoException('invalid frame ciphertext length');
        }
        if (bytes.length - offset < 5 + ctLen) {
          break;
        }
        final ct = Uint8List.sublistView(bytes, offset + 5, offset + 5 + ctLen);
        offset += 5 + ctLen;
        final plain = await decryptor.decryptFrame(flag, ct);
        if (plain.isNotEmpty) {
          sink.add(plain);
          shaSink.add(plain);
        }
        onReceiveProgress?.call(decryptor.receivedPlain, decryptor.plainSize);
      }

      if (offset < bytes.length) {
        buffer.add(Uint8List.sublistView(bytes, offset));
      }
    }

    if (buffer.length > 0 || decryptor == null || !decryptor.finished) {
      throw const HyfcCryptoException('incomplete or trailing stream data');
    }
    shaSink.close();
    return digestSink.value.toString();
  }
}

final class _DigestAccumulator implements Sink<Digest> {
  Digest? _value;

  Digest get value => _value!;

  @override
  void add(Digest data) => _value = data;

  @override
  void close() {}
}

String _unescapeDnsTxt(String raw) {
  final trimmed = raw.trim();
  if (!trimmed.startsWith('"')) {
    return trimmed;
  }
  final out = StringBuffer();
  var inQuote = false;
  var escaped = false;
  for (var i = 0; i < trimmed.length; i++) {
    final ch = trimmed[i];
    if (escaped) {
      out.write(ch);
      escaped = false;
    } else if (ch == '\\' && inQuote) {
      escaped = true;
    } else if (ch == '"') {
      inQuote = !inQuote;
    } else if (inQuote) {
      out.write(ch);
    }
  }
  return out.toString();
}
