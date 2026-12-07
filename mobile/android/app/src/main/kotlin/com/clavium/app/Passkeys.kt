package com.clavium.app

import android.os.CancellationSignal
import androidx.core.content.ContextCompat
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.CredentialManagerCallback
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import androidx.fragment.app.FragmentActivity
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel

/**
 * Passkeys for signing in to the Clavium account, through Android's
 * Credential Manager (Google Password Manager, Samsung Pass, a security
 * key, or any other passkey provider the person uses). The request and
 * response are the standard WebAuthn JSON the server produces and checks.
 */
class Passkeys(private val activity: FragmentActivity) {
    private val cm by lazy { CredentialManager.create(activity) }

    fun register(messenger: BinaryMessenger) {
        MethodChannel(messenger, "clavium/passkeys").setMethodCallHandler { call, result ->
            val json = call.argument<String>("request") ?: ""
            when (call.method) {
                "create" -> create(json, result)
                "get" -> get(json, result)
                else -> result.notImplemented()
            }
        }
    }

    private fun create(json: String, result: MethodChannel.Result) {
        cm.createCredentialAsync(
            activity,
            CreatePublicKeyCredentialRequest(json),
            CancellationSignal(),
            ContextCompat.getMainExecutor(activity),
            object : CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException> {
                override fun onResult(r: CreateCredentialResponse) {
                    if (r is CreatePublicKeyCredentialResponse) result.success(r.registrationResponseJson)
                    else result.error("failed", "Not a passkey", null)
                }

                override fun onError(e: CreateCredentialException) {
                    result.error(if (e is CreateCredentialCancellationException) "cancelled" else "failed", e.message ?: e.type, null)
                }
            },
        )
    }

    private fun get(json: String, result: MethodChannel.Result) {
        cm.getCredentialAsync(
            activity,
            GetCredentialRequest(listOf(GetPublicKeyCredentialOption(json))),
            CancellationSignal(),
            ContextCompat.getMainExecutor(activity),
            object : CredentialManagerCallback<GetCredentialResponse, GetCredentialException> {
                override fun onResult(r: GetCredentialResponse) {
                    val c = r.credential
                    if (c is PublicKeyCredential) result.success(c.authenticationResponseJson)
                    else result.error("failed", "Not a passkey", null)
                }

                override fun onError(e: GetCredentialException) {
                    val code = when (e) {
                        is GetCredentialCancellationException -> "cancelled"
                        is NoCredentialException -> "none"
                        else -> "failed"
                    }
                    result.error(code, e.message ?: e.type, null)
                }
            },
        )
    }
}
