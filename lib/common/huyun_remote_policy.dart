import 'package:fl_clash/common/constant.dart';
import 'package:fl_clash/common/release_version.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/ui/ui.dart';

const huyunRemotePolicySchemaVersion = 1;
const _maxPolicyRev = 1000000000;
const _maxUrlLength = 512;
const _maxTitleLength = 120;
const _maxMessageLength = 1000;
const _minGeoUpdateInterval = 1;
const _maxGeoUpdateInterval = 168;

final _noticeIdPattern = RegExp(r'^[A-Za-z0-9._-]{1,64}$');

final class HuyunRemoteNotice {
  const HuyunRemoteNotice({
    required this.id,
    required this.title,
    required this.message,
    required this.level,
    this.url,
  });

  final String id;
  final String title;
  final String message;
  final BannerLevel level;
  final String? url;

  String get displayText => title.isEmpty ? message : '$title: $message';

  static HuyunRemoteNotice? tryParse(Object? raw) {
    if (raw is! Map) return null;
    final id = raw['id'];
    final message = raw['message'];
    if (id is! String || message is! String) return null;
    final cleanId = id.trim();
    final cleanMessage = message.trim();
    if (!_noticeIdPattern.hasMatch(cleanId) ||
        cleanMessage.isEmpty ||
        cleanMessage.length > _maxMessageLength) {
      return null;
    }
    final titleRaw = raw['title'];
    final cleanTitle = titleRaw is String ? titleRaw.trim() : '';
    if (cleanTitle.length > _maxTitleLength) return null;
    final level = switch (raw['level']) {
      'warning' => BannerLevel.warning,
      'success' => BannerLevel.success,
      null || '' || 'info' => BannerLevel.info,
      _ => null,
    };
    if (level == null) return null;
    final urlRaw = raw['url'];
    String? cleanUrl;
    if (urlRaw is String && urlRaw.trim().isNotEmpty) {
      cleanUrl = parsePolicyHttpsUrl(urlRaw);
      if (cleanUrl == null) return null;
    } else if (urlRaw != null && urlRaw is! String) {
      return null;
    }
    return HuyunRemoteNotice(
      id: cleanId,
      title: cleanTitle,
      message: cleanMessage,
      level: level,
      url: cleanUrl,
    );
  }
}

typedef _ParsedPolicySettings = ({
  int? delayTestTimeout,
  bool? autoCheckUpdate,
  bool? checkCertificate,
  bool? vpnIpv6,
  bool? unifiedDelay,
  bool? tcpConcurrent,
  bool? ipv6,
  bool? dnsIpv6,
  String? testUrl,
  bool? geoAutoUpdate,
  int? geoUpdateInterval,
  Map<GeoResource, String>? geoXUrl,
  UpdateChannel? updateChannel,
});

final class HuyunRemotePolicy {
  const HuyunRemotePolicy({
    required this.schema,
    required this.rev,
    required this.updatedAt,
    this.minAppVersion = '',
    this.maxAppVersion = '',
    this.delayTestTimeout,
    this.autoCheckUpdate,
    this.checkCertificate,
    this.vpnIpv6,
    this.unifiedDelay,
    this.tcpConcurrent,
    this.ipv6,
    this.dnsIpv6,
    this.testUrl,
    this.geoAutoUpdate,
    this.geoUpdateInterval,
    this.geoXUrl,
    this.updateChannel,
    this.notice,
  });

  final int schema;
  final int rev;
  final int updatedAt;
  final String minAppVersion;
  final String maxAppVersion;
  final int? delayTestTimeout;
  final bool? autoCheckUpdate;
  final bool? checkCertificate;
  final bool? vpnIpv6;
  final bool? unifiedDelay;
  final bool? tcpConcurrent;
  final bool? ipv6;
  final bool? dnsIpv6;
  final String? testUrl;
  final bool? geoAutoUpdate;
  final int? geoUpdateInterval;
  final Map<GeoResource, String>? geoXUrl;
  final UpdateChannel? updateChannel;
  final HuyunRemoteNotice? notice;

  bool get hasSettings =>
      delayTestTimeout != null ||
      autoCheckUpdate != null ||
      checkCertificate != null ||
      vpnIpv6 != null ||
      unifiedDelay != null ||
      tcpConcurrent != null ||
      ipv6 != null ||
      dnsIpv6 != null ||
      testUrl != null ||
      geoAutoUpdate != null ||
      geoUpdateInterval != null ||
      (geoXUrl != null && geoXUrl!.isNotEmpty) ||
      updateChannel != null;

  bool appliesToVersion(ReleaseVersion installed) {
    if (minAppVersion.isNotEmpty) {
      final min = ReleaseVersion.tryParse(minAppVersion);
      if (min == null || installed < min) return false;
    }
    if (maxAppVersion.isNotEmpty) {
      final max = ReleaseVersion.tryParse(maxAppVersion);
      if (max == null || installed > max) return false;
    }
    return true;
  }

  Config applyTo(Config config) {
    final appSetting = config.appSettingProps.copyWith(
      delayTestTimeout:
          delayTestTimeout ?? config.appSettingProps.delayTestTimeout,
      autoCheckUpdate:
          autoCheckUpdate ?? config.appSettingProps.autoCheckUpdate,
      checkCertificate:
          checkCertificate ?? config.appSettingProps.checkCertificate,
      updateChannel: updateChannel ?? config.appSettingProps.updateChannel,
    );
    final vpn = config.vpnProps.copyWith(ipv6: vpnIpv6 ?? config.vpnProps.ipv6);
    final clash = config.patchClashConfig;
    final generalKeys = {
      ...clash.generalOverrideKeys,
      if (unifiedDelay != null) GeneralOverrideKey.unifiedDelay,
      if (tcpConcurrent != null) GeneralOverrideKey.tcpConcurrent,
      if (ipv6 != null) GeneralOverrideKey.ipv6,
      if (testUrl != null) GeneralOverrideKey.testUrl,
    };
    final dnsKeys = {
      ...clash.dnsOverrideKeys,
      if (dnsIpv6 != null) DnsOverrideKey.ipv6,
    };
    final updatedClash = clash.copyWith(
      unifiedDelay: unifiedDelay ?? clash.unifiedDelay,
      tcpConcurrent: tcpConcurrent ?? clash.tcpConcurrent,
      ipv6: ipv6 ?? clash.ipv6,
      testUrl: testUrl ?? clash.testUrl,
      generalOverrideKeys: generalKeys,
      dns: dnsIpv6 == null ? clash.dns : clash.dns.copyWith(ipv6: dnsIpv6!),
      dnsOverrideKeys: dnsKeys,
      geoAutoUpdate: geoAutoUpdate ?? clash.geoAutoUpdate,
      geoUpdateInterval: geoUpdateInterval ?? clash.geoUpdateInterval,
      geoXUrl: geoXUrl == null ? clash.geoXUrl : {...clash.geoXUrl, ...geoXUrl!},
    );
    return config.copyWith(
      appSettingProps: appSetting,
      vpnProps: vpn,
      patchClashConfig: updatedClash,
    );
  }

  static HuyunRemotePolicy? tryParse(Object? raw) {
    if (raw is! Map) return null;
    final schema = raw['schema'];
    final rev = raw['rev'];
    if (schema != huyunRemotePolicySchemaVersion ||
        rev is! int ||
        rev < 1 ||
        rev > _maxPolicyRev) {
      return null;
    }
    final updatedAtRaw = raw['updated_at'];
    final updatedAt = updatedAtRaw is int && updatedAtRaw >= 0
        ? updatedAtRaw
        : 0;
    final minVer = _parseVersionBound(raw['min_app_version']);
    final maxVer = _parseVersionBound(raw['max_app_version']);
    if (minVer == null || maxVer == null) return null;
    if (minVer.isNotEmpty && maxVer.isNotEmpty) {
      final minParsed = ReleaseVersion.tryParse(minVer);
      final maxParsed = ReleaseVersion.tryParse(maxVer);
      if (minParsed == null || maxParsed == null || minParsed > maxParsed) {
        return null;
      }
    }
    final parsed = _parsePolicySettings(raw['settings']);
    if (parsed == null) return null;
    final noticeRaw = raw['notice'];
    HuyunRemoteNotice? notice;
    if (noticeRaw != null) {
      notice = HuyunRemoteNotice.tryParse(noticeRaw);
      if (notice == null) return null;
    }
    final policy = HuyunRemotePolicy(
      schema: schema as int,
      rev: rev,
      updatedAt: updatedAt,
      minAppVersion: minVer,
      maxAppVersion: maxVer,
      delayTestTimeout: parsed.delayTestTimeout,
      autoCheckUpdate: parsed.autoCheckUpdate,
      checkCertificate: parsed.checkCertificate,
      vpnIpv6: parsed.vpnIpv6,
      unifiedDelay: parsed.unifiedDelay,
      tcpConcurrent: parsed.tcpConcurrent,
      ipv6: parsed.ipv6,
      dnsIpv6: parsed.dnsIpv6,
      testUrl: parsed.testUrl,
      geoAutoUpdate: parsed.geoAutoUpdate,
      geoUpdateInterval: parsed.geoUpdateInterval,
      geoXUrl: parsed.geoXUrl,
      updateChannel: parsed.updateChannel,
      notice: notice,
    );
    return policy.hasSettings || policy.notice != null ? policy : null;
  }
}

_ParsedPolicySettings? _parsePolicySettings(Object? settingsRaw) {
  if (settingsRaw != null && settingsRaw is! Map) return null;
  final settings = settingsRaw is Map ? settingsRaw : const <Object?, Object?>{};

  final timeoutRaw = settings['delay_test_timeout'];
  int? timeout;
  if (timeoutRaw != null) {
    if (timeoutRaw is! int || !delayTestTimeoutOptions.contains(timeoutRaw)) {
      return null;
    }
    timeout = timeoutRaw;
  }

  final intervalRaw = settings['geo_update_interval'];
  int? geoInterval;
  if (intervalRaw != null) {
    if (intervalRaw is! int ||
        intervalRaw < _minGeoUpdateInterval ||
        intervalRaw > _maxGeoUpdateInterval) {
      return null;
    }
    geoInterval = intervalRaw;
  }

  final testUrlRaw = settings['test_url'];
  String? testUrl;
  if (testUrlRaw != null) {
    testUrl = parsePolicyHttpsUrl(testUrlRaw);
    if (testUrl == null) return null;
  }

  final channelRaw = settings['update_channel'];
  UpdateChannel? updateChannel;
  if (channelRaw != null) {
    updateChannel = switch (channelRaw) {
      'stable' => UpdateChannel.stable,
      'pre' => UpdateChannel.pre,
      _ => null,
    };
    if (updateChannel == null) return null;
  }

  final geoRaw = settings['geox_url'];
  Map<GeoResource, String>? geoXUrl;
  if (geoRaw != null) {
    geoXUrl = _parseGeoXUrl(geoRaw);
    if (geoXUrl == null) return null;
  }

  final autoCheckUpdate = _parseOptionalBool(settings, 'auto_check_update');
  final checkCertificate = _parseOptionalBool(settings, 'check_certificate');
  final vpnIpv6 = _parseOptionalBool(settings, 'vpn_ipv6');
  final unifiedDelay = _parseOptionalBool(settings, 'unified_delay');
  final tcpConcurrent = _parseOptionalBool(settings, 'tcp_concurrent');
  final ipv6 = _parseOptionalBool(settings, 'ipv6');
  final dnsIpv6 = _parseOptionalBool(settings, 'dns_ipv6');
  final geoAutoUpdate = _parseOptionalBool(settings, 'geo_auto_update');
  if (autoCheckUpdate.invalid ||
      checkCertificate.invalid ||
      vpnIpv6.invalid ||
      unifiedDelay.invalid ||
      tcpConcurrent.invalid ||
      ipv6.invalid ||
      dnsIpv6.invalid ||
      geoAutoUpdate.invalid) {
    return null;
  }

  return (
    delayTestTimeout: timeout,
    autoCheckUpdate: autoCheckUpdate.value,
    checkCertificate: checkCertificate.value,
    vpnIpv6: vpnIpv6.value,
    unifiedDelay: unifiedDelay.value,
    tcpConcurrent: tcpConcurrent.value,
    ipv6: ipv6.value,
    dnsIpv6: dnsIpv6.value,
    testUrl: testUrl,
    geoAutoUpdate: geoAutoUpdate.value,
    geoUpdateInterval: geoInterval,
    geoXUrl: geoXUrl,
    updateChannel: updateChannel,
  );
}

String? parsePolicyHttpsUrl(Object? raw) {
  if (raw is! String) return null;
  final trimmed = raw.trim();
  if (trimmed.isEmpty || trimmed.length > _maxUrlLength) return null;
  for (final codeUnit in trimmed.codeUnits) {
    if (codeUnit <= 0x20 || codeUnit == 0x7F) return null;
  }
  final uri = Uri.tryParse(trimmed);
  if (uri == null ||
      uri.scheme != 'https' ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty) {
    return null;
  }
  return trimmed;
}

String? _parseVersionBound(Object? raw) {
  if (raw == null) return '';
  if (raw is! String) return null;
  final trimmed = raw.trim();
  if (trimmed.isEmpty) return '';
  return ReleaseVersion.tryParse(trimmed) != null ? trimmed : null;
}

({bool? value, bool invalid}) _parseOptionalBool(
  Map<Object?, Object?> map,
  String key,
) {
  if (!map.containsKey(key) || map[key] == null) {
    return (value: null, invalid: false);
  }
  final val = map[key];
  return val is bool
      ? (value: val, invalid: false)
      : (value: null, invalid: true);
}

Map<GeoResource, String>? _parseGeoXUrl(Object raw) {
  if (raw is! Map || raw.isEmpty) return null;
  final out = <GeoResource, String>{};
  for (final entry in raw.entries) {
    final resource = switch (entry.key) {
      'mmdb' => GeoResource.MMDB,
      'asn' => GeoResource.ASN,
      'geosite' => GeoResource.GEOSITE,
      _ => null,
    };
    final url = parsePolicyHttpsUrl(entry.value);
    if (resource == null || url == null) return null;
    out[resource] = url;
  }
  return out.isEmpty ? null : out;
}
