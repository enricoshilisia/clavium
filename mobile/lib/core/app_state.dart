// App-wide state: lock status, the visible records, account and sync.
import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/foundation.dart';

import 'api_client.dart';
import 'models.dart';
import 'native.dart';
import 'platform_keys.dart';
import 'storage.dart';
import 'sync_service.dart';
import 'team_service.dart';

enum Phase { loading, onboarding, locked, unlocked }

/// Biometric prompt, abstracted so tests do not need a fingerprint.
abstract class BiometricPrompt {
  Future<bool> available();
  Future<bool> authenticate(String reason);
}

class AppState extends ChangeNotifier {
  AppState({required this.storage, required this.api, required this.biometrics, this.liveSync = true, this.hardwareKey, this.passkeys})
      : sync = SyncService(api, storage);

  /// The phone's secure-hardware key for daily unlock (Android); null
  /// elsewhere, where the older biometric secret is used.
  final HardwareKey? hardwareKey;

  /// The system passkey prompt, for signing in to the account (Android).
  final PasskeyAuthenticator? passkeys;

  final DeviceStorage storage;
  final ApiClient api;
  final BiometricPrompt biometrics;
  final SyncService sync;
  final bool liveSync;

  Phase phase = Phase.loading;
  List<VaultRecord> records = [];
  List<CategoryInfo> categories = [];
  List<String> folders = [];

  String query = '';
  String? categoryFilter;
  String? folderFilter;
  bool favoritesOnly = false;

  AccountSession? session;
  bool syncing = false;
  DateTime? lastSync;
  String? syncError;
  String? syncNotice;

  int autoLockSeconds = 60;

  /// Effective organization policy (strictest across the person's orgs),
  /// refreshed after each sync. Empty when not in any organization.
  Map<String, dynamic> policy = {};
  int? _unlockPasswordLength;
  DateTime? _lastHealthReport;
  bool biometricEnabled = false;
  DateTime? _backgroundedAt;
  bool _liveLoopRunning = false;
  Timer? _syncDebounce;

  // ---------- team vaults ----------
  late final TeamService teams = TeamService(api, storage, _persist);
  List<TeamInfo> teamList = [];
  String? activeTeamId;
  String? teamError;
  Timer? _teamTimer;
  bool _teamSyncing = false;

  TeamInfo? get activeTeam => activeTeamId == null ? null : teamList.where((t) => t.id == activeTeamId).firstOrNull;

  /// True when what is on screen can be changed (personal vault, or a team
  /// vault where this person is a manager or editor).
  bool get canEdit => activeTeam == null || activeTeam!.canWrite;

  void selectTeam(String? id) {
    activeTeamId = id;
    refresh();
  }

  Future<void> syncTeams() async {
    final s = session;
    if (s == null || phase != Phase.unlocked || _teamSyncing) return;
    _teamSyncing = true;
    try {
      final list = await teams.list(s);
      for (final t in list) {
        if (t.hasKey) await teams.sync(s, t);
      }
      teamList = list;
      if (activeTeamId != null && activeTeam == null) activeTeamId = null;
      teamError = null;
    } on ApiException catch (e) {
      teamError = e.message;
    } on CoreException catch (e) {
      teamError = e.message;
    } finally {
      _teamSyncing = false;
      if (phase == Phase.unlocked) refresh();
    }
  }

  void _startTeamTimer() {
    _teamTimer?.cancel();
    if (!liveSync) return;
    _teamTimer = Timer.periodic(const Duration(seconds: 20), (_) => unawaited(syncTeams()));
  }

  void _resetTeams() {
    _teamTimer?.cancel();
    _teamTimer = null;
    teams.forget();
    teamList = [];
    activeTeamId = null;
    teamError = null;
  }

  // ---------- startup ----------

  Future<void> init() async {
    session = await storage.loadSession();
    final prefs = await storage.prefs();
    autoLockSeconds = (prefs['auto_lock_seconds'] as int?) ?? 60;
    biometricEnabled = await storage.secure.read('biometric_secret') != null || await storage.secure.read('biometric_hw_blob') != null;
    phase = await storage.vaultExists() ? Phase.locked : Phase.onboarding;
    notifyListeners();
  }

  Future<void> _persist(dynamic result) async {
    final saved = (result as Map?)?['saved'] as String?;
    if (saved != null) await storage.writeVault(saved);
  }

  /// The autofill screen runs in the same process as the app. If the app's
  /// vault is already unlocked in the core, use it instead of asking again.
  bool adoptUnlockedCore() {
    if (Core.call('is_unlocked') != true) return false;
    phase = Phase.unlocked;
    refresh();
    return true;
  }

  // ---------- lock / unlock ----------

  Future<void> createVault(String masterPassword) async {
    _unlockPasswordLength = masterPassword.length;
    final res = await Core.run('create', {'master_password': masterPassword});
    await _persist(res);
    await _afterUnlock();
  }

  Future<void> unlock(String masterPassword) async {
    _unlockPasswordLength = masterPassword.length;
    final file = await storage.readVault();
    final res = await Core.run('open', {'file': file, 'master_password': masterPassword});
    // A v1 file opened here is upgraded; write the v3 form back at once.
    await _persist(res);
    await _afterUnlock();
  }

  Future<void> unlockWithRecoveryKey(String key) async {
    final file = await storage.readVault();
    await _persist(await Core.run('open_with_recovery_key', {'file': file, 'recovery_key': key}));
    await _afterUnlock();
  }

  Future<bool> unlockWithBiometrics() async {
    if (!biometricEnabled) return false;
    final String? secret;
    final blob = await storage.secure.read('biometric_hw_blob');
    if (blob != null && hardwareKey != null) {
      // The secret is sealed by a key in the phone's secure chip; only the
      // fingerprint / screen-lock prompt releases it.
      try {
        secret = await hardwareKey!.open(blob, 'Unlock your vault');
      } on PlatformKeyException catch (e) {
        if (e.code == 'invalidated') {
          await _forgetBiometrics();
          throw CoreException('Fingerprints changed on this phone. Unlock with your master password, then turn biometric unlock on again.');
        }
        if (e.code == 'cancelled') return false;
        rethrow;
      }
    } else {
      if (!await biometrics.authenticate('Unlock your Clavium vault')) return false;
      secret = await storage.secure.read('biometric_secret');
    }
    if (secret == null) return false;
    final file = await storage.readVault();
    await _persist(await Core.run('open_with_prf', {
      'file': file,
      'credential_id': await _biometricCredentialId(),
      'prf_output': secret,
    }));
    await _afterUnlock();
    return true;
  }

  Future<void> _afterUnlock() async {
    phase = Phase.unlocked;
    refresh();
    if (liveSync) unawaited(Future<void>.delayed(const Duration(seconds: 3), _maybeCheckBreaches));
    if (session != null) {
      unawaited(syncNow());
      if (liveSync) unawaited(_liveLoop());
      _startTeamTimer();
    }
  }

  void lock() {
    _syncDebounce?.cancel();
    _resetTeams();
    breachHits = [];
    breachCheckedAt = null;
    _unlockPasswordLength = null;
    Core.call('lock');
    records = [];
    categories = [];
    folders = [];
    phase = Phase.locked;
    notifyListeners();
  }

  /// Called from the app lifecycle observer.
  void onBackgrounded() => _backgroundedAt = DateTime.now();

  void onResumed() {
    final at = _backgroundedAt;
    _backgroundedAt = null;
    if (phase == Phase.unlocked && at != null && DateTime.now().difference(at).inSeconds >= effectiveAutoLockSeconds) {
      lock();
    } else if (phase == Phase.unlocked && session != null) {
      unawaited(syncNow());
    }
  }

  /// The person's auto-lock choice, capped by organization policy.
  int get effectiveAutoLockSeconds {
    final maxMin = (policy['max_auto_lock_minutes'] as int?) ?? 0;
    return maxMin > 0 && autoLockSeconds > maxMin * 60 ? maxMin * 60 : autoLockSeconds;
  }

  /// Things the organization asks for that this vault does not meet yet.
  /// Is the open vault in strict mode (refreshed at unlock and when changed).
  bool get strictNow {
    try {
      return phase == Phase.unlocked && Core.call('is_strict') == true;
    } catch (_) {
      return false;
    }
  }

  List<String> get policyNotices {
    final out = <String>[];
    final min = (policy['min_master_password_length'] as int?) ?? 0;
    final orgs = ((policy['organizations'] as List?) ?? const []).join(', ');
    if (_unlockPasswordLength != null && _unlockPasswordLength! < min) {
      out.add('$orgs requires a master password of at least $min characters. Change it in Settings.');
    }
    if (policy['require_recovery_key'] == true && phase == Phase.unlocked && !slots().any((s) => s['kind'] == 'recovery')) {
      out.add('$orgs asks you to create a recovery key. Do it in Settings.');
    }
    if (policy['require_strict_mode'] == true && phase == Phase.unlocked && !strictNow) {
      out.add('$orgs requires strict mode (master password AND fingerprint). Turn it on in Settings; until then its team vaults stay closed.');
    }
    return out;
  }

  bool get exportAllowed => policy['allow_export'] != false;

  Future<void> _afterSync(AccountSession s) async {
    try {
      policy = await api.getPolicy(s);
    } catch (_) {
      // Keep the last known policy when offline.
    }
    final now = DateTime.now();
    if (_lastHealthReport == null || now.difference(_lastHealthReport!).inMinutes >= 30) {
      try {
        final h = health();
        final reused = (h['reused'] as List).fold<int>(0, (n, g) => n + (g as List).length);
        await api.reportHealth(s, {
          'score': h['score'],
          'total': h['with_password'],
          'weak': (h['weak'] as List).length,
          'reused': reused,
          'old': (h['old'] as List).length,
          'without_totp': (h['without_totp'] as List).length,
          'breached': (h['breached'] as List? ?? const []).length,
          'has_recovery_key': slots().any((x) => x['kind'] == 'recovery'),
        });
        _lastHealthReport = now;
      } catch (_) {}
    }
  }

  Future<void> setAutoLock(int seconds) async {
    autoLockSeconds = seconds;
    await storage.setPref('auto_lock_seconds', seconds);
    notifyListeners();
  }

  // ---------- records ----------

  void refresh() {
    if (phase != Phase.unlocked) return;
    final team = activeTeam;
    if (team != null) {
      records = team.hasKey ? teams.records(team.id, query: query) : [];
      notifyListeners();
      return;
    }
    final list = Core.call('list', {
      'query': query,
      'category': categoryFilter,
      'folder': folderFilter,
      'favorites_only': favoritesOnly,
    }) as List;
    records = list.map((r) => VaultRecord(r as Map<String, dynamic>)).toList();
    categories = (Core.call('categories') as List)
        .map((c) => CategoryInfo(c['slug'] as String, c['label'] as String, c['count'] as int))
        .toList();
    folders = (Core.call('folders') as List).cast<String>();
    notifyListeners();
  }

  void setQuery(String q) {
    query = q;
    refresh();
  }

  void setCategoryFilter(String? c) {
    categoryFilter = c;
    refresh();
  }

  void setFolderFilter(String? f) {
    folderFilter = f;
    refresh();
  }

  void setFavoritesOnly(bool v) {
    favoritesOnly = v;
    refresh();
  }

  List<VaultRecord> totpRecords() => (Core.call('list', {'with_totp_only': true}) as List)
      .map((r) => VaultRecord(r as Map<String, dynamic>))
      .toList();

  VaultRecord? get(String id) {
    if (activeTeam != null) return teams.get(activeTeam!.id, id);
    try {
      return VaultRecord(Core.call('get', {'id': id}) as Map<String, dynamic>);
    } on CoreException {
      return null;
    }
  }

  Future<VaultRecord> addRecord(Map<String, dynamic> input) async {
    if (activeTeam != null) {
      final r = await teams.add(activeTeam!.id, input);
      _teamChanged();
      return r;
    }
    final res = Core.call('add', {'record': input}) as Map;
    await _persist(res);
    _changed();
    return VaultRecord(res['record'] as Map<String, dynamic>);
  }

  Future<VaultRecord> updateRecord(String id, Map<String, dynamic> input) async {
    if (activeTeam != null) {
      final r = await teams.update(activeTeam!.id, id, input);
      _teamChanged();
      return r;
    }
    final res = Core.call('update', {'id': id, 'record': input}) as Map;
    await _persist(res);
    _changed();
    return VaultRecord(res['record'] as Map<String, dynamic>);
  }

  Future<void> toggleFavorite(String id) async {
    await _persist(Core.call('toggle_favorite', {'id': id}));
    _changed();
  }

  Future<void> deleteRecord(String id) async {
    if (activeTeam != null) {
      await teams.delete(activeTeam!.id, id);
      _teamChanged();
      return;
    }
    await _persist(Core.call('delete', {'id': id}));
    _changed();
  }

  Future<void> setCategory(String id, String? category, {bool learn = true}) async {
    await _persist(Core.call('set_category', {'id': id, 'category': category, 'learn': learn}));
    _changed();
  }

  Future<void> createFolder(String name) async {
    await _persist(Core.call('create_folder', {'name': name}));
    _changed();
  }

  void _teamChanged() {
    refresh();
    _syncDebounce?.cancel();
    _syncDebounce = Timer(const Duration(seconds: 2), () => unawaited(syncTeams()));
  }

  void _changed() {
    refresh();
    if (session != null) {
      _syncDebounce?.cancel();
      _syncDebounce = Timer(const Duration(seconds: 2), () => unawaited(syncNow()));
    }
  }

  // ---------- breached passwords ----------

  /// From the last check in this unlocked session: [{id, title, count, team_id}].
  List<Map<String, dynamic>> breachHits = [];
  DateTime? breachCheckedAt;
  bool breachChecking = false;

  Future<bool> breachAutoEnabled() async => (await storage.prefs())['breach_auto'] != false;
  Future<void> setBreachAuto(bool on) async {
    await storage.setPref('breach_auto', on);
    notifyListeners();
  }

  /// Check every saved password against leaked-password lists. Only the
  /// first 5 characters of each password's SHA-1 leave the device.
  Future<void> checkBreaches() async {
    if (phase != Phase.unlocked || breachChecking) return;
    breachChecking = true;
    notifyListeners();
    try {
      final prefixes = ((Core.call('breach_prefixes') as Map)['prefixes'] as List).cast<String>();
      final ranges = <String, String>{};
      for (var i = 0; i < prefixes.length; i += 6) {
        final batch = prefixes.skip(i).take(6).toList();
        final bodies = await Future.wait(batch.map(api.pwnedRange));
        for (var j = 0; j < batch.length; j++) {
          ranges[batch[j]] = bodies[j];
        }
      }
      if (phase != Phase.unlocked) return;
      final out = Core.call('breach_apply', {'ranges': ranges}) as Map;
      breachHits = (out['breached'] as List).map((h) => Map<String, dynamic>.from(h as Map)).toList();
      breachCheckedAt = DateTime.now();
      _lastHealthReport = null; // report the new count with the next sync
    } finally {
      breachChecking = false;
      notifyListeners();
    }
  }

  Map<String, dynamic>? breachFor(String recordId) => breachHits.where((h) => h['id'] == recordId).firstOrNull;

  Future<void> _maybeCheckBreaches() async {
    if (breachCheckedAt != null && DateTime.now().difference(breachCheckedAt!) < const Duration(hours: 24)) return;
    if (!await breachAutoEnabled()) return;
    try {
      await checkBreaches();
    } catch (_) {
      // offline: next time
    }
  }

  /// Email breach status from the server (only with Have I Been Pwned set up).
  Future<Map<String, dynamic>?> emailBreaches() async {
    final s = session;
    if (s == null) return null;
    try {
      return Map<String, dynamic>.from(await api.call(s, 'GET', '/api/breaches/mine/') as Map);
    } catch (_) {
      return null;
    }
  }

  Future<Map<String, dynamic>> setEmailBreachCheck(bool enabled) async =>
      Map<String, dynamic>.from(await api.call(session!, 'POST', '/api/breaches/mine/', body: {'enabled': enabled}) as Map);

  // ---------- share links and the phishing guard ----------

  bool get shareAllowed => session != null && policy['allow_share_links'] != false;

  /// Check a web address against known brands and this person's saved sites.
  Map<String, dynamic> checkLink(String url) => Map<String, dynamic>.from(Core.call('check_link', {'url': url}) as Map);

  /// Encrypt an item (or a note) and upload it; returns the link to send.
  /// The key is only ever in the link's #fragment.
  Future<({String url, String expiresAt})> createShare({
    String? recordId,
    String? text,
    required String title,
    String? passphrase,
    bool includeTotp = false,
    int hours = 24,
    int views = 1,
  }) async {
    final s = session;
    if (s == null) throw CoreException('Sign in first to send share links.');
    final made = await Core.run('share_create', {
      'id': ?recordId,
      if (recordId != null && activeTeam != null) 'team_id': activeTeam!.id,
      'text': ?text,
      'title': title,
      if (passphrase != null && passphrase.trim().isNotEmpty) 'passphrase': passphrase.trim(),
      'include_totp': includeTotp,
    }) as Map;
    final draft = Map<String, dynamic>.from(made['draft'] as Map);
    final key = draft.remove('link_key') as String;
    final out = await api.call(s, 'POST', '/api/shares/', body: {...draft, 'rounds': made['rounds'], 'expires_in_hours': hours, 'max_views': views}) as Map;
    final titles = Map<String, dynamic>.from((await storage.prefs())['share_titles'] as Map? ?? {});
    titles[out['id'] as String] = title;
    await storage.setPref('share_titles', titles);
    return (url: '${out['url']}#$key', expiresAt: out['expires_at'] as String);
  }

  Future<List<Map<String, dynamic>>> listShares() async {
    final rows = (await api.call(session!, 'GET', '/api/shares/') as List).cast<Map<String, dynamic>>();
    final titles = Map<String, dynamic>.from((await storage.prefs())['share_titles'] as Map? ?? {});
    return [for (final r in rows) {...r, 'title': titles[r['id']]}];
  }

  Future<void> revokeShare(String id) => api.call(session!, 'DELETE', '/api/shares/$id/');

  Map<String, dynamic> health() => Map<String, dynamic>.from(Core.call('health') as Map);

  // ---------- account ----------

  String get _platform => kIsWeb ? 'web' : defaultTargetPlatform.name;
  String get _deviceName => kIsWeb
      ? 'Clavium Web'
      : 'Clavium ${defaultTargetPlatform.name[0].toUpperCase()}${defaultTargetPlatform.name.substring(1)}';

  Future<void> register(String server, String email, String accountPassword) =>
      api.register(server, email, accountPassword);

  Future<void> signIn(String server, String email, String accountPassword) async {
    final s = await api.signIn(server, email, accountPassword,
        clientDeviceId: await storage.clientDeviceId(), deviceName: _deviceName, platform: _platform);
    session = s;
    await storage.saveSession(s);
    notifyListeners();
    if (phase == Phase.unlocked) {
      await syncNow();
      if (liveSync) unawaited(_liveLoop());
      _startTeamTimer();
    }
  }

  Future<void> signOut() async {
    final s = session;
    session = null;
    _resetTeams();
    await storage.saveSession(null);
    await storage.setPref('keyring_revision', null);
    refresh();
    if (s != null) {
      try {
        await api.signOut(s);
      } catch (_) {
        // Offline: the local session is gone either way.
      }
    }
  }

  /// A new device: sign in, fetch the keyring, unlock it with the master
  /// password, then pull every record.
  Future<void> restoreFromAccount(String server, String email, String accountPassword, String masterPassword) async {
    final s = await api.signIn(server, email, accountPassword,
        clientDeviceId: await storage.clientDeviceId(), deviceName: _deviceName, platform: _platform);
    await restoreWithSession(s, masterPassword);
  }

  /// A new device that already signed in (password or passkey): fetch the
  /// keyring, unlock it with the master password, pull everything.
  Future<void> restoreWithSession(AccountSession s, String masterPassword) async {
    final ring = await api.getKeyring(s);
    if (ring == null) {
      throw SyncException('This account has no synced vault yet. Create a vault instead, then turn on sync.');
    }
    final res = await Core.run('open_from_keyring', {'header': ring['header'], 'master_password': masterPassword});
    session = s;
    await storage.saveSession(s);
    await storage.setPref('keyring_revision', ring['revision']);
    await _persist(res);
    await sync.pull(s);
    await _afterUnlock();
  }

  // ---------- passkeys for the Clavium account ----------

  bool get passkeysSupported => passkeys != null;

  /// Sign in to the account with a passkey instead of the account password.
  /// Returns the new session (also stored) without touching the vault.
  Future<AccountSession> passkeySession(String server) async {
    final pk = passkeys;
    if (pk == null) throw CoreException('Passkeys are not available on this device.');
    final o = await api.publicCall(server, 'POST', '/api/accounts/passkeys/login/options/') as Map;
    final String response;
    try {
      response = await pk.get(o['options'] as String);
    } on PlatformKeyException catch (e) {
      if (e.code == 'none') throw CoreException('No Clavium passkey on this phone. Sign in with your password, then add one under Settings.');
      if (e.code == 'cancelled') throw CoreException('Cancelled.');
      rethrow;
    }
    final d = await api.publicCall(server, 'POST', '/api/accounts/passkeys/login/', body: {
      'ceremony': o['ceremony'],
      'credential': jsonDecode(response),
      'client_device_id': await storage.clientDeviceId(),
      'name': _deviceName,
      'platform': _platform,
    }) as Map;
    return AccountSession(server: server, token: d['token'] as String, email: (d['account'] as Map)['email'] as String, deviceId: d['device_id'].toString());
  }

  /// Turn on sync for this (already unlocked) vault by signing in with a passkey.
  Future<void> signInWithPasskey(String server) async {
    final s = await passkeySession(server);
    session = s;
    await storage.saveSession(s);
    notifyListeners();
    if (phase == Phase.unlocked) {
      await syncNow();
      if (liveSync) unawaited(_liveLoop());
      _startTeamTimer();
    }
  }

  Future<List<Map<String, dynamic>>> listPasskeys() async =>
      (await api.call(session!, 'GET', '/api/accounts/passkeys/') as List).cast<Map<String, dynamic>>();

  /// Make a passkey for this account in the phone's passkey provider.
  Future<void> addPasskey() async {
    final pk = passkeys;
    final s = session;
    if (pk == null || s == null) throw CoreException('Sign in first, on a phone that supports passkeys.');
    final o = await api.call(s, 'POST', '/api/accounts/passkeys/register/options/') as Map;
    final String response;
    try {
      response = await pk.create(o['options'] as String);
    } on PlatformKeyException catch (e) {
      if (e.code == 'cancelled') return;
      rethrow;
    }
    await api.call(s, 'POST', '/api/accounts/passkeys/register/', body: {
      'ceremony': o['ceremony'],
      'credential': jsonDecode(response),
      'name': _deviceName,
    });
    notifyListeners();
  }

  Future<void> removePasskey(String id) async {
    await api.call(session!, 'DELETE', '/api/accounts/passkeys/$id/');
    notifyListeners();
  }

  Future<void>? _inFlight;
  bool _again = false;

  /// Sync now. If a sync is already running, this waits for it and then
  /// runs once more, so a change made mid-sync is never left unpushed.
  Future<void> syncNow() {
    if (_inFlight != null) {
      _again = true;
      return _inFlight!;
    }
    final f = _syncLoop();
    _inFlight = f;
    return f.whenComplete(() => _inFlight = null);
  }

  Future<void> _syncLoop() async {
    do {
      _again = false;
      await _syncOnce();
    } while (_again);
  }

  Future<void> _syncOnce() async {
    final s = session;
    if (s == null || phase != Phase.unlocked) return;
    syncing = true;
    syncError = null;
    notifyListeners();
    try {
      final out = await sync.syncNow(s);
      syncNotice = out.notice;
      lastSync = DateTime.now();
      if (out.pulled > 0) refresh();
      await _afterSync(s);
      await syncTeams();
    } on ApiException catch (e) {
      syncError = e.message;
      if (e.status == 401) {
        session = null;
        await storage.saveSession(null);
      }
    } on SyncException catch (e) {
      syncError = e.message;
    } on CoreException catch (e) {
      syncError = e.message;
    } finally {
      syncing = false;
      notifyListeners();
    }
  }

  /// Long-poll the server while unlocked and signed in, so a change made
  /// on another device shows up here within a second or two.
  Future<void> _liveLoop() async {
    if (_liveLoopRunning) return;
    _liveLoopRunning = true;
    try {
      // The first sync creates the account's keyring if needed; only then
      // can the long-poll succeed.
      if (_inFlight != null) await _inFlight;
      while (phase == Phase.unlocked && session != null) {
        try {
          final changed = await sync.pull(session!, wait: true);
          if (changed > 0 && phase == Phase.unlocked) {
            lastSync = DateTime.now();
            refresh();
          }
        } catch (_) {
          await Future<void>.delayed(const Duration(seconds: 5));
        }
      }
    } finally {
      _liveLoopRunning = false;
    }
  }

  // ---------- QR device linking ----------

  static bool _sameServer(String a, String b) =>
      a.trim().replaceAll(RegExp(r'/+$'), '').toLowerCase() == b.trim().replaceAll(RegExp(r'/+$'), '').toLowerCase();

  /// New device: start a link and return what the QR code shows. Call
  /// [waitForLink] next.
  Future<LinkStart> startLink(String server) async {
    final qr = Core.call('link_begin') as Map;
    final res = await api.linkStart(server, {
      'public_key': qr['public_key'],
      'client_device_id': await storage.clientDeviceId(),
      'name': _deviceName,
      'platform': _platform,
    });
    final uri = Uri(scheme: 'clavium', host: 'link', queryParameters: {
      'v': '1',
      'id': res['id'] as String,
      'k': qr['public_key'] as String,
      'x': qr['link_secret'] as String,
      // Left out for the default server: a shorter link is a sparser QR
      // code, which phone cameras read faster.
      if (!_sameServer(server, defaultServer)) 's': server,
    }).toString();
    return LinkStart(server: server, id: res['id'] as String, pollToken: res['poll_token'] as String, qr: uri, code: qr['code'] as String);
  }

  /// New device: wait for the phone to approve, then open the vault.
  /// Returns false if the link expired or was declined.
  Future<bool> waitForLink(LinkStart link, {bool Function()? cancelled}) async {
    final deadline = DateTime.now().add(const Duration(minutes: 2, seconds: 10));
    while (DateTime.now().isBefore(deadline)) {
      if (cancelled?.call() ?? false) return false;
      final r = await api.linkPoll(link.server, link.id, link.pollToken);
      switch (r['status']) {
        case 'approved':
          final token = r['token'] as String;
          final ring = await api.getKeyringWithToken(link.server, token);
          if (ring == null) throw SyncException('Your account has no synced vault yet.');
          final opened = Core.call('link_finish', {'envelope': r['envelope'], 'header': ring['header']});
          final s = AccountSession(
            server: link.server,
            token: token,
            email: (r['account'] as Map)['email'] as String,
            deviceId: r['device_id'] as String,
          );
          session = s;
          await storage.saveSession(s);
          await storage.setPref('keyring_revision', ring['revision']);
          await _persist(opened);
          // Every record must decrypt with the linked key; a wrong key
          // fails here, before anything is shown.
          await sync.pull(s);
          await _afterUnlock();
          return true;
        case 'pending':
          continue;
        default:
          Core.call('link_cancel');
          return false;
      }
    }
    Core.call('link_cancel');
    return false;
  }

  /// Approving phone: check a scanned QR and return what to show the
  /// person before they approve.
  Future<LinkInspection> inspectLink(String scanned) async {
    final s = session;
    if (s == null) throw CoreException('Sign in on this device first (Settings, Turn on sync).');
    final uri = Uri.tryParse(scanned);
    final q = uri?.queryParameters ?? const {};
    if (uri == null || uri.scheme != 'clavium' || uri.host != 'link' || q['id'] == null || q['k'] == null || q['x'] == null) {
      throw CoreException('That is not a Clavium sign-in QR code.');
    }
    final target = q['s'] ?? defaultServer;
    if (!_sameServer(target, s.server)) {
      throw CoreException('That device is signing in to a different Clavium server ($target).');
    }
    final info = await api.linkInfo(s, q['id']!);
    if (info['public_key'] != q['k']) throw CoreException('This QR code does not match its sign-in request.');
    final code = Core.call('link_code', {'public_key': q['k'], 'link_secret': q['x']}) as String;
    return LinkInspection(
      id: q['id']!,
      publicKey: q['k']!,
      linkSecret: q['x']!,
      deviceName: info['name'] as String,
      platform: info['platform'] as String? ?? '',
      ip: info['requester_ip'] as String? ?? '',
      code: code,
    );
  }

  Future<void> approveLink(LinkInspection l) async {
    final s = session!;
    if (await biometrics.available() && !await biometrics.authenticate('Approve signing in ${l.deviceName}')) {
      throw CoreException('Not approved.');
    }
    final env = Core.call('link_approve', {'public_key': l.publicKey, 'link_secret': l.linkSecret}) as Map;
    await api.linkApprove(s, l.id, l.publicKey, Map<String, dynamic>.from(env));
  }

  Future<void> denyLink(LinkInspection l) async {
    final s = session;
    if (s != null) await api.linkDeny(s, l.id);
  }

  // ---------- unlock methods ----------

  Future<String> _biometricCredentialId() async => 'device:${await storage.clientDeviceId()}';

  // ---------- strict mode: master password AND this phone's hardware key ----------

  /// Strict mode is on for the vault file on this phone.
  Future<bool> vaultIsStrict() async {
    try {
      return Core.call('header_is_strict', {'file': await storage.readVault()}) == true;
    } catch (_) {
      return false;
    }
  }

  /// Strict mode was turned on from another device and waits to be set up here.
  Future<bool> strictSetupPending() async => (await storage.prefs())['strict_pending'] != null;

  /// This phone's hardware-held secret (asks for fingerprint / screen lock),
  /// created the first time it is needed.
  Future<String> _deviceSecret(String reason) async {
    final hw = hardwareKey;
    if (hw == null || !await hw.available()) {
      throw CoreException('Strict mode needs a phone with a fingerprint, face or screen lock set up.');
    }
    final blob = await storage.secure.read('biometric_hw_blob');
    if (blob != null) {
      try {
        return await hw.open(blob, reason);
      } on PlatformKeyException catch (e) {
        if (e.code == 'cancelled') throw CoreException('Cancelled.');
        if (e.code != 'invalidated') rethrow;
      }
    }
    final r = Random.secure();
    final secret = base64Encode(List<int>.generate(32, (_) => r.nextInt(256)));
    try {
      await storage.secure.write('biometric_hw_blob', await hw.seal(secret, reason));
    } on PlatformKeyException catch (e) {
      if (e.code == 'cancelled') throw CoreException('Cancelled.');
      rethrow;
    }
    return secret;
  }

  /// Unlock in strict mode: master password, then fingerprint.
  Future<void> unlockStrict(String masterPassword) async {
    final blob = await storage.secure.read('biometric_hw_blob');
    if (blob == null || hardwareKey == null) {
      throw CoreException('This phone is not set up for strict mode. Approve it from another of your devices with the QR code, or use your recovery key.');
    }
    final String secret;
    try {
      secret = await hardwareKey!.open(blob, 'Unlock your vault');
    } on PlatformKeyException catch (e) {
      if (e.code == 'cancelled') throw CoreException('Cancelled.');
      if (e.code == 'invalidated') {
        throw CoreException('Fingerprints changed on this phone, so its strict-mode key no longer works. Use your recovery key, or approve this phone from another device.');
      }
      rethrow;
    }
    _unlockPasswordLength = masterPassword.length;
    await _persist(await Core.run('open_strict', {
      'file': await storage.readVault(),
      'master_password': masterPassword,
      'device_id': await storage.clientDeviceId(),
      'device_secret': secret,
    }));
    await _afterUnlock();
  }

  Future<void> enableStrictMode(String masterPassword) async {
    final secret = await _deviceSecret('Turn on strict mode');
    await _persist(Core.call('strict_enable', {
      'master_password': masterPassword,
      'device_id': await storage.clientDeviceId(),
      'device_secret': secret,
    }));
    // Fingerprint-only unlock is gone: strict needs the password as well.
    await storage.secure.delete('biometric_slot');
    await storage.secure.delete('biometric_secret');
    biometricEnabled = false;
    notifyListeners();
    unawaited(syncNow());
  }

  Future<void> disableStrictMode(String masterPassword) async {
    await _persist(Core.call('strict_disable', {'master_password': masterPassword}));
    notifyListeners();
    unawaited(syncNow());
  }

  /// Strict mode was turned on elsewhere: join it on this phone.
  Future<void> adoptStrictMode(String masterPassword) async {
    final pending = (await storage.prefs())['strict_pending'] as Map?;
    if (pending == null) return;
    final secret = await _deviceSecret('Set up strict mode on this phone');
    await _persist(Core.call('strict_adopt', {
      'header': pending['header'],
      'master_password': masterPassword,
      'device_id': await storage.clientDeviceId(),
      'device_secret': secret,
    }));
    await storage.setPref('keyring_revision', pending['revision']);
    await storage.setPref('strict_pending', null);
    await storage.secure.delete('biometric_slot');
    await storage.secure.delete('biometric_secret');
    biometricEnabled = false;
    syncNotice = null;
    notifyListeners();
    await syncNow(); // publish this phone in the strict slot
  }

  /// True when biometric unlock uses the phone's secure hardware key.
  Future<bool> biometricIsHardwareBound() async => await storage.secure.read('biometric_hw_blob') != null;

  Future<void> enableBiometrics() async {
    final r = Random.secure();
    final secret = base64Encode(List<int>.generate(32, (_) => r.nextInt(256)));
    String? sealed;
    if (hardwareKey != null && await hardwareKey!.available()) {
      try {
        sealed = await hardwareKey!.seal(secret, 'Turn on fingerprint unlock');
      } on PlatformKeyException catch (e) {
        if (e.code == 'cancelled') return;
        rethrow;
      }
    } else {
      if (!await biometrics.available()) {
        throw CoreException('This device has no fingerprint, face or screen-lock unlock set up.');
      }
      if (!await biometrics.authenticate('Turn on biometric unlock')) return;
    }
    // Replace any older slot for this device first.
    final old = await storage.secure.read('biometric_slot');
    if (old != null) {
      try {
        await _persist(Core.call('remove_slot', {'slot_id': old}));
      } on CoreException {
        // already gone
      }
    }
    final res = Core.call('add_prf_slot', {
      'credential_id': await _biometricCredentialId(),
      'prf_salt': base64Encode(utf8.encode('device-biometric')),
      'prf_output': secret,
      'label': _deviceName,
    }) as Map;
    await _persist(res);
    if (sealed != null) {
      await storage.secure.write('biometric_hw_blob', sealed);
      await storage.secure.delete('biometric_secret');
    } else {
      await storage.secure.write('biometric_secret', secret);
    }
    await storage.secure.write('biometric_slot', res['slot_id'] as String);
    biometricEnabled = true;
    notifyListeners();
    unawaited(syncNow());
  }

  Future<void> disableBiometrics() async {
    final slot = await storage.secure.read('biometric_slot');
    if (slot != null && phase == Phase.unlocked) {
      try {
        await _persist(Core.call('remove_slot', {'slot_id': slot}));
      } on CoreException {
        // Slot already gone.
      }
    }
    await _forgetBiometrics();
    unawaited(syncNow());
  }

  Future<void> _forgetBiometrics() async {
    await storage.secure.delete('biometric_secret');
    await storage.secure.delete('biometric_hw_blob');
    await storage.secure.delete('biometric_slot');
    try {
      await hardwareKey?.remove();
    } catch (_) {}
    biometricEnabled = false;
    notifyListeners();
  }

  Future<void> changeMasterPassword(String newPassword, {String? oldPassword}) async {
    final min = (policy['min_master_password_length'] as int?) ?? 10;
    if (newPassword.length < min) {
      throw CoreException('Your organization requires at least $min characters.');
    }
    _unlockPasswordLength = newPassword.length;
    await _persist(await Core.run('change_master_password', {'new_password': newPassword, 'old_password': ?oldPassword}));
    unawaited(syncNow());
  }

  Future<String> createRecoveryKey() async {
    final res = Core.call('add_recovery_key') as Map;
    await _persist(res);
    _lastHealthReport = null;
    unawaited(syncNow());
    return res['recovery_key'] as String;
  }

  List<Map<String, dynamic>> slots() => (Core.call('slots') as List).cast<Map<String, dynamic>>();

  /// Erase the vault from this device (not from the server).
  Future<void> eraseThisDevice() async {
    Core.call('lock');
    await storage.deleteVault();
    await storage.secure.delete('biometric_secret');
    await storage.secure.delete('biometric_slot');
    await storage.setPref('keyring_revision', null);
    biometricEnabled = false;
    records = [];
    phase = Phase.onboarding;
    notifyListeners();
  }
}

class LinkStart {
  LinkStart({required this.server, required this.id, required this.pollToken, required this.qr, required this.code});
  final String server;
  final String id;
  final String pollToken;
  final String qr;
  final String code;
}

class LinkInspection {
  LinkInspection({
    required this.id,
    required this.publicKey,
    required this.linkSecret,
    required this.deviceName,
    required this.platform,
    required this.ip,
    required this.code,
  });
  final String id;
  final String publicKey;
  final String linkSecret;
  final String deviceName;
  final String platform;
  final String ip;
  final String code;
}
