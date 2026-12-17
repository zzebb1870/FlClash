import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

const hyfcProtocolVersion = 1;
const hyfcStreamHeaderLen = 24;
const hyfcAeadTagLen = 16;
const hyfcNonceLen = 12;
const hyfcKeyLen = 32;
const hyfcSigLen = 64;

final _streamMagic = Uint8List.fromList([0x48, 0x59, 0x46, 0x53]);
final _bootSigPrefix = utf8.encode('HYFC-BOOT-v1\x00');
final _bootSalt = utf8.encode('HYFC-BOOT-SALT-v1');
final _bootInfo = utf8.encode('HYFC-BOOT-AEAD-v1');
final _bootAad = utf8.encode('HYFC-BOOT-v1');

final _reqInfo = utf8.encode('HYFC-REQ-v1');
final _respInfo = utf8.encode('HYFC-RESP-v1');
final _streamInfo = utf8.encode('HYFC-STREAM-v1');

final hyfcCheckReqAadPrefix = Uint8List.fromList(
  utf8.encode('HYFC-CHECK-REQ-v1\x00'),
);
final _checkRespAadPrefix = utf8.encode('HYFC-CHECK-RESP-v1\x00');
final hyfcDlReqAadPrefix = Uint8List.fromList(
  utf8.encode('HYFC-DL-REQ-v1\x00'),
);
final _manifestSigPrefix = utf8.encode('HYFC-MANIFEST-v1\x00');

final _ed25519 = Ed25519();
final _x25519 = X25519();
final _hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: hyfcKeyLen);
final _aead = Chacha20.poly1305Aead();
final _rng = Random.secure();

final class HyfcCryptoException implements Exception {
  const HyfcCryptoException(this.message);

  final String message;

  @override
  String toString() => 'HyfcCryptoException: $message';
}

Uint8List randomSecureBytes(int length) {
  final out = Uint8List(length);
  for (var i = 0; i < length; i++) {
    out[i] = _rng.nextInt(256);
  }
  return out;
}

String randomHexId(int byteLength) {
  final bytes = randomSecureBytes(byteLength);
  final buf = StringBuffer();
  for (final b in bytes) {
    buf.write(b.toRadixString(16).padLeft(2, '0'));
  }
  return buf.toString();
}

String b64uEncode(List<int> bytes) {
  return base64Url.encode(bytes).replaceAll('=', '');
}

Uint8List b64uDecode(String text, {int? expectedLen}) {
  if (text.isEmpty || text.length > 131072) {
    throw const HyfcCryptoException('invalid base64url input');
  }
  final pad = (4 - (text.length % 4)) % 4;
  final Uint8List raw;
  try {
    raw = Uint8List.fromList(base64Url.decode('$text${'=' * pad}'));
  } on FormatException {
    throw const HyfcCryptoException('base64url decode failed');
  }
  if (b64uEncode(raw) != text) {
    throw const HyfcCryptoException('non-canonical base64url');
  }
  if (expectedLen != null && raw.length != expectedLen) {
    throw const HyfcCryptoException('unexpected decoded length');
  }
  return raw;
}

Uint8List canonicalJsonBytes(Object? value) {
  final buf = StringBuffer();
  _writeCanonicalJson(buf, value);
  return Uint8List.fromList(utf8.encode(buf.toString()));
}

void _writeCanonicalJson(StringBuffer buf, Object? value) {
  if (value is Map) {
    final keys = value.keys.map((k) => k.toString()).toList()..sort();
    buf.write('{');
    for (var i = 0; i < keys.length; i++) {
      if (i > 0) buf.write(',');
      buf
        ..write(jsonEncode(keys[i]))
        ..write(':');
      _writeCanonicalJson(buf, value[keys[i]]);
    }
    buf.write('}');
    return;
  }
  if (value is List) {
    buf.write('[');
    for (var i = 0; i < value.length; i++) {
      if (i > 0) buf.write(',');
      _writeCanonicalJson(buf, value[i]);
    }
    buf.write(']');
    return;
  }
  buf.write(jsonEncode(value));
}

Future<Uint8List> _hkdf32(List<int> ikm, List<int> salt, List<int> info) async {
  final key = await _hkdf.deriveKey(
    secretKey: SecretKey(ikm),
    nonce: salt,
    info: info,
  );
  return Uint8List.fromList(await key.extractBytes());
}

bool _isAllZero(List<int> bytes) {
  var acc = 0;
  for (final b in bytes) {
    acc |= b;
  }
  return acc == 0;
}

Uint8List _concat(List<List<int>> parts) {
  final total = parts.fold<int>(0, (sum, part) => sum + part.length);
  final out = Uint8List(total);
  var offset = 0;
  for (final part in parts) {
    out.setRange(offset, offset + part.length, part);
    offset += part.length;
  }
  return out;
}

Future<Uint8List> _aeadEncrypt(
  Uint8List key,
  Uint8List nonce,
  List<int> plain,
  List<int> aad,
) async {
  final box = await _aead.encrypt(
    plain,
    secretKey: SecretKey(key),
    nonce: nonce,
    aad: aad,
  );
  return _concat([box.cipherText, box.mac.bytes]);
}

Future<Uint8List> _aeadDecrypt(
  Uint8List key,
  Uint8List nonce,
  Uint8List ctWithTag,
  List<int> aad,
) async {
  if (ctWithTag.length < hyfcAeadTagLen) {
    throw const HyfcCryptoException('ciphertext too short');
  }
  final split = ctWithTag.length - hyfcAeadTagLen;
  final box = SecretBox(
    ctWithTag.sublist(0, split),
    nonce: nonce,
    mac: Mac(ctWithTag.sublist(split)),
  );
  try {
    return Uint8List.fromList(
      await _aead.decrypt(box, secretKey: SecretKey(key), aad: aad),
    );
  } on SecretBoxAuthenticationError {
    throw const HyfcCryptoException('aead authentication failed');
  }
}

Future<void> _verifyEd25519(
  Uint8List pkRaw,
  List<int> prefix,
  Uint8List payload,
  Uint8List sig,
) async {
  if (pkRaw.length != hyfcKeyLen || sig.length != hyfcSigLen) {
    throw const HyfcCryptoException('invalid ed25519 key or signature length');
  }
  final ok = await _ed25519.verify(
    _concat([prefix, payload]),
    signature: Signature(
      sig,
      publicKey: SimplePublicKey(pkRaw, type: KeyPairType.ed25519),
    ),
  );
  if (!ok) {
    throw const HyfcCryptoException('ed25519 signature invalid');
  }
}

Future<Map<String, dynamic>> openBootstrapEnvelope({
  required String wireBlob,
  required Uint8List ed25519PublicKey,
  required Uint8List bootstrapKey,
}) async {
  if (!wireBlob.startsWith('v1.')) {
    throw const HyfcCryptoException('invalid bootstrap prefix');
  }
  if (bootstrapKey.length != hyfcKeyLen) {
    throw const HyfcCryptoException('invalid bootstrap key length');
  }
  final packed = b64uDecode(wireBlob.substring(3));
  if (packed.length < hyfcNonceLen + hyfcSigLen + hyfcAeadTagLen + 2) {
    throw const HyfcCryptoException('bootstrap envelope too short');
  }
  final nonce = packed.sublist(0, hyfcNonceLen);
  final ct = packed.sublist(hyfcNonceLen);
  final encKey = await _hkdf32(bootstrapKey, _bootSalt, _bootInfo);
  final plain = await _aeadDecrypt(encKey, nonce, ct, _bootAad);
  if (plain.length < hyfcSigLen + 2) {
    throw const HyfcCryptoException('bootstrap plaintext too short');
  }
  final sig = plain.sublist(0, hyfcSigLen);
  final rawJson = plain.sublist(hyfcSigLen);
  await _verifyEd25519(ed25519PublicKey, _bootSigPrefix, rawJson, sig);
  final Object? decoded;
  try {
    decoded = jsonDecode(utf8.decode(rawJson));
  } on FormatException {
    throw const HyfcCryptoException('bootstrap JSON invalid');
  }
  if (decoded is! Map<String, dynamic>) {
    throw const HyfcCryptoException('bootstrap payload must be an object');
  }
  return decoded;
}

String joinBootstrapTxtRecords(Iterable<String> records) {
  final indexed = <int, String>{};
  int? expectedTotal;
  for (final raw in records) {
    final text = raw.trim();
    if (!text.startsWith('hy1:')) continue;
    final first = text.indexOf(':');
    final second = text.indexOf(':', first + 1);
    if (second < 0) continue;
    final header = text.substring(first + 1, second);
    final slash = header.indexOf('/');
    if (slash <= 0) continue;
    final idx = int.tryParse(header.substring(0, slash));
    final total = int.tryParse(header.substring(slash + 1));
    if (idx == null || total == null || total < 1 || total > 32) continue;
    if (idx < 0 || idx >= total) continue;
    expectedTotal ??= total;
    if (expectedTotal != total) continue;
    indexed[idx] = text.substring(second + 1);
  }
  if (expectedTotal == null || indexed.length != expectedTotal) {
    throw const HyfcCryptoException('incomplete bootstrap TXT chunks');
  }
  final buf = StringBuffer();
  for (var i = 0; i < expectedTotal; i++) {
    buf.write(indexed[i]);
  }
  return buf.toString();
}

typedef SealedClientRequest = ({
  Map<String, dynamic> envelope,
  Uint8List clientEpk,
  Uint8List reqNonce,
  Uint8List respKey,
  Uint8List streamKey,
});

Future<SealedClientRequest> sealClientRequest({
  required Map<String, dynamic> payload,
  required Uint8List serverX25519PublicKey,
  required Uint8List aadPrefix,
  Uint8List? ephemeralSeed,
  Uint8List? nonce,
}) async {
  if (serverX25519PublicKey.length != hyfcKeyLen) {
    throw const HyfcCryptoException('invalid server x25519 public key');
  }
  final keyPair = ephemeralSeed == null
      ? await _x25519.newKeyPair()
      : await _x25519.newKeyPairFromSeed(ephemeralSeed);
  final clientEpk = Uint8List.fromList(
    (await keyPair.extractPublicKey()).bytes,
  );
  final sharedKey = await _x25519.sharedSecretKey(
    keyPair: keyPair,
    remotePublicKey: SimplePublicKey(
      serverX25519PublicKey,
      type: KeyPairType.x25519,
    ),
  );
  final shared = Uint8List.fromList(await sharedKey.extractBytes());
  if (_isAllZero(shared)) {
    throw const HyfcCryptoException('invalid low-order x25519 point');
  }
  final salt = _concat([clientEpk, serverX25519PublicKey]);
  final reqKey = await _hkdf32(shared, salt, _reqInfo);
  final respKey = await _hkdf32(shared, salt, _respInfo);
  final streamKey = await _hkdf32(shared, salt, _streamInfo);
  final reqNonce = nonce ?? randomSecureBytes(hyfcNonceLen);
  if (reqNonce.length != hyfcNonceLen) {
    throw const HyfcCryptoException('invalid request nonce length');
  }
  final ct = await _aeadEncrypt(
    reqKey,
    reqNonce,
    canonicalJsonBytes(payload),
    _concat([aadPrefix, clientEpk]),
  );
  return (
    envelope: {
      'v': hyfcProtocolVersion,
      'epk': b64uEncode(clientEpk),
      'n': b64uEncode(reqNonce),
      'ct': b64uEncode(ct),
    },
    clientEpk: clientEpk,
    reqNonce: reqNonce,
    respKey: respKey,
    streamKey: streamKey,
  );
}

Future<Map<String, dynamic>> openServerResponse({
  required Map<String, dynamic> envelope,
  required Uint8List ed25519PublicKey,
  required Uint8List respKey,
  required Uint8List clientEpk,
  required Uint8List reqNonce,
}) async {
  if (envelope['v'] != hyfcProtocolVersion) {
    throw const HyfcCryptoException('unsupported response version');
  }
  final nRaw = envelope['n'];
  final ctRaw = envelope['ct'];
  if (nRaw is! String || ctRaw is! String) {
    throw const HyfcCryptoException('malformed response envelope');
  }
  final iv = b64uDecode(nRaw, expectedLen: hyfcNonceLen);
  final ct = b64uDecode(ctRaw);
  if (ct.length < hyfcSigLen + hyfcAeadTagLen + 2) {
    throw const HyfcCryptoException('response ciphertext too short');
  }
  final aad = _concat([_checkRespAadPrefix, clientEpk, reqNonce]);
  final plain = await _aeadDecrypt(respKey, iv, ct, aad);
  final sig = plain.sublist(0, hyfcSigLen);
  final rawJson = plain.sublist(hyfcSigLen);
  await _verifyEd25519(ed25519PublicKey, _manifestSigPrefix, rawJson, sig);
  final Object? decoded;
  try {
    decoded = jsonDecode(utf8.decode(rawJson));
  } on FormatException {
    throw const HyfcCryptoException('response JSON invalid');
  }
  if (decoded is! Map<String, dynamic>) {
    throw const HyfcCryptoException('response payload must be an object');
  }
  return decoded;
}

final class HyfcStreamDecryptor {
  HyfcStreamDecryptor._({
    required Uint8List streamKey,
    required Uint8List header,
    required this.chunkSize,
    required this.noncePrefix,
    required this.plainSize,
  }) : _streamKey = streamKey,
       _header = header;

  factory HyfcStreamDecryptor(Uint8List streamKey, Uint8List header) {
    if (streamKey.length != hyfcKeyLen) {
      throw const HyfcCryptoException('invalid stream key length');
    }
    if (header.length != hyfcStreamHeaderLen) {
      throw const HyfcCryptoException('invalid stream header length');
    }
    for (var i = 0; i < 4; i++) {
      if (header[i] != _streamMagic[i]) {
        throw const HyfcCryptoException('invalid stream magic');
      }
    }
    final version = header[4];
    final flags = header[5];
    final chunkLog2 = header[6];
    final reserved = header[7];
    if (version != hyfcProtocolVersion ||
        flags != 0 ||
        reserved != 0 ||
        chunkLog2 < 12 ||
        chunkLog2 > 20) {
      throw const HyfcCryptoException('unsupported stream header parameters');
    }
    final noncePrefix = Uint8List.fromList(header.sublist(8, 16));
    final view = ByteData.sublistView(header, 16, 24);
    final plainSize = view.getUint64(0, Endian.big);
    if (plainSize < 0) {
      throw const HyfcCryptoException('invalid stream size');
    }
    return HyfcStreamDecryptor._(
      streamKey: streamKey,
      header: Uint8List.fromList(header),
      chunkSize: 1 << chunkLog2,
      noncePrefix: noncePrefix,
      plainSize: plainSize,
    );
  }

  final Uint8List _streamKey;
  final Uint8List _header;
  final int chunkSize;
  final Uint8List noncePrefix;
  final int plainSize;

  int _seq = 0;
  int _receivedPlain = 0;
  bool _finished = false;

  int get receivedPlain => _receivedPlain;
  bool get finished => _finished;

  Future<Uint8List> decryptFrame(int flag, Uint8List ctWithTag) async {
    if (_finished) {
      throw const HyfcCryptoException('trailing frame after stream end');
    }
    if (flag != 0 && flag != 1) {
      throw const HyfcCryptoException('invalid stream chunk flag');
    }
    if (ctWithTag.length < hyfcAeadTagLen ||
        ctWithTag.length > chunkSize + hyfcAeadTagLen) {
      throw const HyfcCryptoException('invalid encrypted chunk size');
    }
    final nonce = Uint8List(hyfcNonceLen)..setRange(0, 8, noncePrefix);
    ByteData.sublistView(nonce, 8, 12).setUint32(0, _seq, Endian.big);
    final aad = Uint8List(hyfcStreamHeaderLen + 1)
      ..setRange(0, hyfcStreamHeaderLen, _header)
      ..[hyfcStreamHeaderLen] = flag;
    final plain = await _aeadDecrypt(_streamKey, nonce, ctWithTag, aad);
    if (flag == 0 && plain.isEmpty) {
      throw const HyfcCryptoException('empty non-final stream chunk');
    }
    _seq++;
    _receivedPlain += plain.length;
    if (_receivedPlain > plainSize) {
      throw const HyfcCryptoException('stream exceeded declared size');
    }
    if (flag == 1) {
      if (_receivedPlain != plainSize) {
        throw const HyfcCryptoException('truncated stream');
      }
      _finished = true;
    }
    return plain;
  }
}
