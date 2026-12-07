package com.clavium.app

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Daily vault unlock with a key that lives in the phone's secure hardware
 * (StrongBox when the phone has it, otherwise the TEE). The key can only be
 * used after a fingerprint, face or screen-lock check, cannot be copied out,
 * and stops working if someone adds a new fingerprint.
 *
 * It seals a random secret; that secret opens the vault's device key slot.
 * Without the hardware, the sealed blob is useless.
 */
class HardwareKey(private val activity: FragmentActivity) {
    private val alias = "clavium-unlock-v1"

    private val authenticators: Int
        get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) BIOMETRIC_STRONG or DEVICE_CREDENTIAL else BIOMETRIC_STRONG

    fun register(messenger: BinaryMessenger) {
        MethodChannel(messenger, "clavium/hwkey").setMethodCallHandler { call, result ->
            when (call.method) {
                "available" -> result.success(
                    BiometricManager.from(activity).canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS,
                )
                "seal" -> seal(call.argument<String>("secret") ?: "", call.argument<String>("reason") ?: "Clavium", result)
                "open" -> open(call.argument<String>("blob") ?: "", call.argument<String>("reason") ?: "Clavium", result)
                "remove" -> {
                    try {
                        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
                    } catch (_: Exception) {
                    }
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun newKey(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                }
                if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true)
            }
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(spec)
            generateKey()
        }
    }

    private fun freshKey(): SecretKey {
        try {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
        } catch (_: Exception) {
        }
        return try {
            newKey(strongBox = true)
        } catch (_: Exception) {
            newKey(strongBox = false) // no StrongBox chip on this phone
        }
    }

    private fun existingKey(): SecretKey? =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(alias, null) as? SecretKey

    private fun prompt(cipher: Cipher, reason: String, result: MethodChannel.Result, done: (Cipher) -> Unit) {
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Clavium")
            .setSubtitle(reason)
            .setAllowedAuthenticators(authenticators)
            .apply { if (authenticators and DEVICE_CREDENTIAL == 0) setNegativeButtonText("Use master password") }
            .build()
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                val c = r.cryptoObject?.cipher
                if (c == null) result.error("failed", "No key from the prompt", null) else done(c)
            }

            override fun onAuthenticationError(code: Int, message: CharSequence) {
                val cancelled = code == BiometricPrompt.ERROR_USER_CANCELED || code == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                    code == BiometricPrompt.ERROR_CANCELED
                result.error(if (cancelled) "cancelled" else "failed", message.toString(), null)
            }
        }
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback).authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun seal(secretB64: String, reason: String, result: MethodChannel.Result) {
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, freshKey()) }
            prompt(cipher, reason, result) { c ->
                try {
                    val ct = c.doFinal(Base64.decode(secretB64, Base64.NO_WRAP))
                    result.success(Base64.encodeToString(c.iv + ct, Base64.NO_WRAP))
                } catch (e: Exception) {
                    result.error("failed", e.message, null)
                }
            }
        } catch (e: Exception) {
            result.error("failed", e.message, null)
        }
    }

    private fun open(blobB64: String, reason: String, result: MethodChannel.Result) {
        try {
            val blob = Base64.decode(blobB64, Base64.NO_WRAP)
            val key = existingKey() ?: return result.error("invalidated", "The unlock key is gone", null)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob.copyOfRange(0, 12)))
            }
            prompt(cipher, reason, result) { c ->
                try {
                    result.success(Base64.encodeToString(c.doFinal(blob.copyOfRange(12, blob.size)), Base64.NO_WRAP))
                } catch (e: Exception) {
                    result.error("failed", e.message, null)
                }
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            // A fingerprint was added or removed: the master password is needed once.
            result.error("invalidated", "Fingerprints changed on this phone", null)
        } catch (e: Exception) {
            result.error("failed", e.message, null)
        }
    }
}
