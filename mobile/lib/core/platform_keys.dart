// Native security hardware, through small platform channels:
// - HardwareKey: a key in the phone's secure chip, usable only after a
//   fingerprint, face or screen-lock check (daily vault unlock).
// - PasskeyAuthenticator: the system passkey prompt (account sign-in).
// Both are absent on the web and in tests unless a fake is given.

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

class PlatformKeyException implements Exception {
  PlatformKeyException(this.code, this.message);
  final String code; // cancelled, invalidated, none, failed
  final String message;
  @override
  String toString() => message;
}

abstract class HardwareKey {
  Future<bool> available();

  /// Seal [secretB64] under a fresh hardware key; shows the system prompt.
  Future<String> seal(String secretB64, String reason);

  /// Unseal a blob from [seal]; shows the system prompt.
  Future<String> open(String blob, String reason);
  Future<void> remove();
}

abstract class PasskeyAuthenticator {
  /// WebAuthn creation options JSON in, registration response JSON out.
  Future<String> create(String requestJson);

  /// WebAuthn request options JSON in, assertion response JSON out.
  Future<String> get(String requestJson);
}

Future<T> _guard<T>(Future<T> Function() f) async {
  try {
    return await f();
  } on PlatformException catch (e) {
    throw PlatformKeyException(e.code, e.message ?? e.code);
  }
}

class ChannelHardwareKey implements HardwareKey {
  static const _ch = MethodChannel('clavium/hwkey');
  @override
  Future<bool> available() async {
    try {
      return await _ch.invokeMethod<bool>('available') ?? false;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<String> seal(String secretB64, String reason) =>
      _guard(() async => (await _ch.invokeMethod<String>('seal', {'secret': secretB64, 'reason': reason}))!);
  @override
  Future<String> open(String blob, String reason) => _guard(() async => (await _ch.invokeMethod<String>('open', {'blob': blob, 'reason': reason}))!);
  @override
  Future<void> remove() => _guard(() => _ch.invokeMethod('remove'));
}

class ChannelPasskeys implements PasskeyAuthenticator {
  static const _ch = MethodChannel('clavium/passkeys');
  @override
  Future<String> create(String requestJson) => _guard(() async => (await _ch.invokeMethod<String>('create', {'request': requestJson}))!);
  @override
  Future<String> get(String requestJson) => _guard(() async => (await _ch.invokeMethod<String>('get', {'request': requestJson}))!);
}

bool get platformHasSecureKeys => !kIsWeb && defaultTargetPlatform == TargetPlatform.android;
