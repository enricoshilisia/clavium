// Hardware-bound fingerprint unlock and passkey sign-in, with fakes for
// the phone's security chip and the system passkey prompt.
import 'dart:convert';
import 'dart:io';

import 'package:clavium/core/api_client.dart';
import 'package:clavium/core/app_state.dart';
import 'package:clavium/core/blob_store_io.dart';
import 'package:clavium/core/native.dart';
import 'package:clavium/core/platform_keys.dart';
import 'package:clavium/core/storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

import 'app_flow_test.dart' show FakeBiometrics;

/// Seals by reversing the bytes: enough to prove the app stores only the
/// sealed form and needs the "chip" to get the secret back.
class FakeChip implements HardwareKey {
  bool invalidated = false;
  bool cancel = false;
  int prompts = 0;
  @override
  Future<bool> available() async => true;
  @override
  Future<String> seal(String secretB64, String reason) async {
    prompts++;
    if (cancel) throw PlatformKeyException('cancelled', 'cancelled');
    return base64Encode(base64Decode(secretB64).reversed.toList());
  }

  @override
  Future<String> open(String blob, String reason) async {
    prompts++;
    if (invalidated) throw PlatformKeyException('invalidated', 'fingerprints changed');
    if (cancel) throw PlatformKeyException('cancelled', 'cancelled');
    return base64Encode(base64Decode(blob).reversed.toList());
  }

  @override
  Future<void> remove() async {}
}

class FakePasskeys implements PasskeyAuthenticator {
  final seen = <String>[];
  @override
  Future<String> create(String requestJson) async {
    seen.add(requestJson);
    return jsonEncode({'id': 'cred', 'rawId': 'cred', 'type': 'public-key', 'response': {'clientDataJSON': 'x', 'attestationObject': 'y'}});
  }

  @override
  Future<String> get(String requestJson) async {
    seen.add(requestJson);
    return jsonEncode({'id': 'cred', 'rawId': 'cred', 'type': 'public-key', 'response': {'clientDataJSON': 'x', 'authenticatorData': 'y', 'signature': 'z'}});
  }
}

void main() {
  late Directory dir;
  setUp(() => dir = Directory.systemTemp.createTempSync('clavium_hw'));
  tearDown(() => dir.deleteSync(recursive: true));

  test('fingerprint unlock keeps only the hardware-sealed secret', () async {
    final chip = FakeChip();
    final storage = DeviceStorage(secure: MemoryStore(), blobs: DirectoryBlobStore(() async => dir));
    final app = AppState(storage: storage, api: ApiClient(), biometrics: FakeBiometrics(), liveSync: false, hardwareKey: chip);
    await app.init();
    await app.createVault('correct horse battery staple');
    await app.addRecord({'title': 'Bank', 'password': 'p'});
    await app.enableBiometrics();
    expect(app.biometricEnabled, isTrue);
    expect(await storage.secure.read('biometric_secret'), isNull, reason: 'no plain secret on the phone');
    expect(await storage.secure.read('biometric_hw_blob'), isNotNull);
    expect(await app.biometricIsHardwareBound(), isTrue);

    app.lock();
    expect(await app.unlockWithBiometrics(), isTrue);
    expect(app.records.single.title, 'Bank');

    app.lock();
    chip.cancel = true;
    expect(await app.unlockWithBiometrics(), isFalse, reason: 'cancelled prompt just returns');
    chip.cancel = false;

    chip.invalidated = true;
    await expectLater(app.unlockWithBiometrics(), throwsA(isA<CoreException>()));
    expect(app.biometricEnabled, isFalse, reason: 'a changed fingerprint set needs the master password once');
    expect(await storage.secure.read('biometric_hw_blob'), isNull);
    await app.unlock('correct horse battery staple');
    expect(app.records.single.title, 'Bank');
    app.lock();
  });

  test('passkey sign-in sends the options to the system prompt and the answer back', () async {
    final calls = <String, Object?>{};
    final client = MockClient((req) async {
      calls[req.url.path] = req.body.isEmpty ? null : jsonDecode(req.body);
      switch (req.url.path) {
        case '/api/accounts/passkeys/login/options/':
          return http.Response(jsonEncode({'ceremony': 'c1', 'options': '{"challenge":"abc","rpId":"clavium.test"}'}), 200);
        case '/api/accounts/passkeys/login/':
          return http.Response(jsonEncode({'device_id': 'd1', 'token': 't1', 'account': {'id': 'a1', 'email': 'me@example.com'}}), 201);
      }
      return http.Response('{}', 404);
    });
    final keys = FakePasskeys();
    final app = AppState(
      storage: DeviceStorage(secure: MemoryStore(), blobs: DirectoryBlobStore(() async => dir)),
      api: ApiClient(client: client),
      biometrics: FakeBiometrics(),
      liveSync: false,
      passkeys: keys,
    );
    await app.init();
    final s = await app.passkeySession('https://clavium.test');
    expect((s.token, s.email, s.deviceId), ('t1', 'me@example.com', 'd1'));
    expect(keys.seen.single, contains('"challenge":"abc"'));
    final sent = calls['/api/accounts/passkeys/login/'] as Map;
    expect(sent['ceremony'], 'c1');
    expect((sent['credential'] as Map)['rawId'], 'cred');
    expect(sent['client_device_id'], isNotEmpty);
  });

  test('strict mode: password and fingerprint together, and a second phone joins', () async {
    const pw = 'correct horse battery staple';
    final dirB = Directory.systemTemp.createTempSync('clavium_hw_b');
    addTearDown(() => dirB.deleteSync(recursive: true));
    final a = AppState(
      storage: DeviceStorage(secure: MemoryStore(), blobs: DirectoryBlobStore(() async => dir)),
      api: ApiClient(),
      biometrics: FakeBiometrics(),
      liveSync: false,
      hardwareKey: FakeChip(),
    );
    await a.init();
    await a.createVault(pw);
    await a.addRecord({'title': 'Bank', 'password': 'p'});
    // Phone B has the same vault from before strict mode.
    final fileBefore = await a.storage.readVault();
    await expectLater(a.enableStrictMode(pw), throwsA(isA<CoreException>()), reason: 'needs a recovery key first');
    await a.createRecoveryKey();
    await a.enableStrictMode(pw);
    expect(await a.vaultIsStrict(), isTrue);
    final strictHeader = (Core.call('sync_state') as Map)['header'];
    a.lock();
    await expectLater(a.unlock(pw), throwsA(anything), reason: 'the password alone no longer opens it');
    await a.unlockStrict(pw);
    expect(a.records.single.title, 'Bank');
    a.lock();

    final storageB = DeviceStorage(secure: MemoryStore(), blobs: DirectoryBlobStore(() async => dirB));
    await storageB.writeVault(fileBefore);
    final b = AppState(storage: storageB, api: ApiClient(), biometrics: FakeBiometrics(), liveSync: false, hardwareKey: FakeChip());
    await b.init();
    await b.unlock(pw); // still the old way, until it joins
    await storageB.setPref('strict_pending', {'header': strictHeader, 'revision': 2});
    expect(await b.strictSetupPending(), isTrue);
    await b.adoptStrictMode(pw);
    expect(await b.vaultIsStrict(), isTrue);
    expect(await b.strictSetupPending(), isFalse);
    b.lock();
    await expectLater(b.unlock(pw), throwsA(anything));
    await b.unlockStrict(pw);
    expect(b.records.single.title, 'Bank');
    b.lock();
  });
}
