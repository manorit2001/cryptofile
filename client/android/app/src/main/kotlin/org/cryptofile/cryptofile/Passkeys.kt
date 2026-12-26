package org.cryptofile.cryptofile

import android.app.Activity
import android.content.Context
import android.credentials.CreateCredentialException
import android.credentials.CreateCredentialRequest
import android.credentials.CreateCredentialResponse
import android.credentials.CredentialManager
import android.credentials.CredentialOption
import android.credentials.GetCredentialException
import android.credentials.GetCredentialRequest
import android.credentials.GetCredentialResponse
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject

class Passkeys(private val activity: Activity, messenger: BinaryMessenger) {
    private val channel = MethodChannel(messenger, "cryptofile/passkeys")
    var resumed = false
    private var pending: MethodChannel.Result? = null
    private var signal: CancellationSignal? = null

    init {
        channel.setMethodCallHandler { call, result ->
            when (call.method) {
                "available" -> result.success(managerAvailable())
                "cancel" -> {
                    cancel()
                    result.success(null)
                }
                "create", "get" -> {
                    val json = call.arguments as? String
                    when {
                        !managerAvailable() || !resumed || activity.isFinishing || activity.isDestroyed ->
                            result.error("unavailable", "Passkeys are unavailable", null)
                        pending != null -> result.error("busy", "A passkey request is already in progress", null)
                        json.isNullOrEmpty() -> result.error("invalid_request", "Missing passkey request", null)
                        else -> start(call.method == "create", json, result)
                    }
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun managerAvailable(): Boolean = Build.VERSION.SDK_INT >= 34 &&
        activity.getSystemService(Context.CREDENTIAL_SERVICE) != null

    private fun cancel() {
        val result = pending
        pending = null
        signal?.cancel()
        signal = null
        result?.error("cancelled", "Passkey request cancelled", null)
    }

    fun dispose() {
        cancel()
        channel.setMethodCallHandler(null)
    }

    @android.annotation.TargetApi(34)
    private fun start(create: Boolean, json: String, result: MethodChannel.Result) {
        try {
            val request = JSONObject(json)
            val data = Bundle().apply {
                putString("androidx.credentials.BUNDLE_KEY_SUBTYPE", "androidx.credentials.BUNDLE_VALUE_SUBTYPE_${if (create) "CREATE_PUBLIC_KEY_CREDENTIAL_REQUEST" else "GET_PUBLIC_KEY_CREDENTIAL_OPTION"}")
                putString("androidx.credentials.BUNDLE_KEY_REQUEST_JSON", json)
                putByteArray("androidx.credentials.BUNDLE_KEY_CLIENT_DATA_HASH", null)
                putBoolean("androidx.credentials.BUNDLE_KEY_IS_AUTO_SELECT_ALLOWED", false)
            }
            val candidate = Bundle(data)
            if (create) {
                val user = request.getJSONObject("user")
                val name = user.getString("name")
                require(name.isNotEmpty())
                val display = Bundle().apply {
                    putCharSequence("androidx.credentials.BUNDLE_KEY_USER_ID", name)
                    val displayName = user.optString("displayName", "")
                    if (displayName.isNotEmpty()) putCharSequence("androidx.credentials.BUNDLE_KEY_USER_DISPLAY_NAME", displayName)
                }
                data.putBundle("androidx.credentials.BUNDLE_KEY_REQUEST_DISPLAY_INFO", display)
                data.putBoolean("androidx.credentials.BUNDLE_KEY_PREFER_IMMEDIATELY_AVAILABLE_CREDENTIALS", false)
            }
            val cancellation = CancellationSignal()
            pending = result
            signal = cancellation
            val manager = activity.getSystemService(CredentialManager::class.java)
                ?: throw IllegalStateException()
            if (create) {
                val frameworkRequest = CreateCredentialRequest.Builder(TYPE, data, candidate)
                    .setAlwaysSendAppInfoToProvider(true).build()
                manager.createCredential(activity, frameworkRequest, cancellation, activity.mainExecutor,
                    object : OutcomeReceiver<CreateCredentialResponse, CreateCredentialException> {
                        override fun onResult(response: CreateCredentialResponse) = finish(result, response.data.getString("androidx.credentials.BUNDLE_KEY_REGISTRATION_RESPONSE_JSON"))
                        override fun onError(error: CreateCredentialException) = fail(result)
                    })
            } else {
                val option = CredentialOption.Builder(TYPE, data, candidate).build()
                val frameworkRequest = GetCredentialRequest.Builder(Bundle()).addCredentialOption(option).build()
                manager.getCredential(activity, frameworkRequest, cancellation, activity.mainExecutor,
                    object : OutcomeReceiver<GetCredentialResponse, GetCredentialException> {
                        override fun onResult(response: GetCredentialResponse) = finish(result,
                            if (response.credential.type == TYPE) response.credential.data.getString("androidx.credentials.BUNDLE_KEY_AUTHENTICATION_RESPONSE_JSON") else null)
                        override fun onError(error: GetCredentialException) = fail(result)
                    })
            }
        } catch (_: Exception) {
            if (pending === result) {
                pending = null
                signal = null
            }
            result.error("passkey_failed", "Passkey request failed", null)
        }
    }

    private fun finish(result: MethodChannel.Result, json: String?) {
        if (pending !== result) return
        pending = null
        signal = null
        if (json.isNullOrEmpty()) result.error("passkey_failed", "Invalid passkey response", null)
        else result.success(json)
    }

    private fun fail(result: MethodChannel.Result) {
        if (pending !== result) return
        pending = null
        signal = null
        result.error("passkey_failed", "Passkey request failed", null)
    }

    companion object {
        private const val TYPE = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL"
    }
}
