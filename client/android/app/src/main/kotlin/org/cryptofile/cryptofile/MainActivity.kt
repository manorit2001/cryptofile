package org.cryptofile.cryptofile

import android.app.Activity
import android.content.Intent
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.Scope
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class MainActivity : FlutterActivity() {
    private val limit = 4 * 1024 * 1024
    private val executor = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val destroyed = AtomicBoolean(false)
    private val generation = AtomicInteger(0)
    private var channel: MethodChannel? = null
    private var passkeys: Passkeys? = null
    private var oauthChannel: MethodChannel? = null
    private var oauthPending: MethodChannel.Result? = null
    private var oauthGeneration = 0
    private var oauthUiOpen = false
    private val driveFileScope = Scope("https://www.googleapis.com/auth/drive.file")
    private var pending: MethodChannel.Result? = null
    private var destination: Uri? = null
    private var destinationCancelled = false

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }

    override fun onResume() {
        super.onResume()
        passkeys?.resumed = true
        CtapNfc.attach(this)
    }

    override fun onPause() {
        passkeys?.resumed = false
        CtapNfc.detach(this)
        super.onPause()
    }

    override fun onDestroy() {
        CtapNfc.detach(this)
        passkeys?.dispose()
        passkeys = null
        destroyed.set(true)
        generation.incrementAndGet()
        destination = null
        pending = null
        oauthGeneration++
        oauthPending = null
        oauthChannel?.setMethodCallHandler(null)
        oauthChannel = null
        channel?.setMethodCallHandler(null)
        channel = null
        executor.shutdown()
        super.onDestroy()
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        passkeys?.dispose()
        passkeys = Passkeys(this, flutterEngine.dartExecutor.binaryMessenger)
        oauthChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "cryptofile/oauth")
        oauthChannel?.setMethodCallHandler { call, result ->
            when (call.method) {
                "authorize" -> {
                    if (call.arguments != "google-drive-file") {
                        result.error("invalid_request", "Unsupported authorization request", null)
                    } else if (oauthPending != null || oauthUiOpen) {
                        result.error("busy", "Authorization is already in progress", null)
                    } else {
                        val token = ++oauthGeneration
                        oauthPending = result
                        val request = AuthorizationRequest.builder().setRequestedScopes(listOf(driveFileScope)).build()
                        Identity.getAuthorizationClient(this).authorize(request)
                            .addOnSuccessListener { authorization ->
                                if (token != oauthGeneration || destroyed.get()) return@addOnSuccessListener
                                if (authorization.hasResolution()) {
                                    try {
                                        oauthUiOpen = true
                                        startIntentSenderForResult(authorization.pendingIntent!!.intentSender, 3, null, 0, 0, 0)
                                    } catch (_: Exception) {
                                        oauthUiOpen = false
                                        finishAuthorization(null)
                                    }
                                } else {
                                    finishAuthorization(authorization)
                                }
                            }
                            .addOnFailureListener {
                                if (token == oauthGeneration && !destroyed.get()) finishAuthorization(null)
                            }
                    }
                }
                "cancel" -> {
                    oauthGeneration++
                    oauthPending?.error("cancelled", "Authorization cancelled", null)
                    oauthPending = null
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
        channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "cryptofile/documents")
        channel?.setMethodCallHandler { call, result ->
                when (call.method) {
                    "openDocument", "chooseDestination" -> {
                        if (pending != null) {
                            result.error("busy", "A document picker is already open", null)
                            return@setMethodCallHandler
                        }
                        generation.incrementAndGet()
                        destination = null
                        destinationCancelled = false
                        val save = call.method == "chooseDestination"
                        val name = call.argument<String>("name")
                        if (save && name.isNullOrEmpty()) {
                            result.error("invalid_name", "A filename is required", null)
                            return@setMethodCallHandler
                        }
                        val intent = Intent(if (save) Intent.ACTION_CREATE_DOCUMENT else Intent.ACTION_OPEN_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE)
                            .setType(if (save) "application/octet-stream" else "*/*")
                        if (save) intent.putExtra(Intent.EXTRA_TITLE, name)
                        try {
                            pending = result
                            startActivityForResult(intent, if (save) 2 else 1)
                        } catch (_: Exception) {
                            pending = null
                            result.error("picker_failed", "Document picker failed", null)
                        }
                    }
                    "cancelDestination" -> {
                        generation.incrementAndGet()
                        destinationCancelled = true
                        destination = null
                        result.success(null)
                    }
                    "writeDestination" -> {
                        val uri = destination
                        destination = null
                        val bytes = call.argument<ByteArray>("bytes")
                        if (uri == null || bytes == null || bytes.size > limit) {
                            bytes?.fill(0)
                            result.error("invalid_write", "Missing destination or bytes, or document exceeds 4 MiB", null)
                        } else {
                            val token = generation.get()
                            executor.execute {
                                var error: String? = null
                                try {
                                    if (destroyed.get() || token != generation.get()) {
                                        error = "cancelled"
                                    } else {
                                        val stream = contentResolver.openOutputStream(uri, "wt")
                                            ?: throw IllegalStateException()
                                        stream.use { it.write(bytes) }
                                    }
                                } catch (_: Exception) {
                                    error = "write_failed"
                                } finally {
                                    bytes.fill(0)
                                }
                                val outcome = error
                                main.post {
                                    if (!destroyed.get()) {
                                        if (outcome == null) result.success(null)
                                        else result.error(outcome, "Document write did not complete", null)
                                    }
                                }
                            }
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }

    private fun finishAuthorization(authorization: AuthorizationResult?) {
        val result = oauthPending ?: return
        oauthPending = null
        val token = authorization?.accessToken
        if (token.isNullOrEmpty() || authorization.grantedScopes?.contains(driveFileScope.scopeUri) != true) {
            result.error("authorization_failed", "Authorization failed or requested scope was not granted", null)
        } else {
            result.success(token)
        }
    }

    @Deprecated("Android activity result API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 3) {
            oauthUiOpen = false
            if (oauthPending != null) {
                val authorization = try {
                    if (resultCode == Activity.RESULT_OK) Identity.getAuthorizationClient(this).getAuthorizationResultFromIntent(data) else null
                } catch (_: Exception) {
                    null
                }
                finishAuthorization(authorization)
            }
            return
        }
        if (requestCode != 1 && requestCode != 2) return
        val result = pending ?: return
        pending = null
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || uri == null) {
            result.success(if (requestCode == 2) false else null)
            return
        }
        if (uri.scheme != "content") {
            result.error("invalid_uri", "Invalid document URI", null)
            return
        }
        if (requestCode == 2) {
            if (destinationCancelled) {
                result.success(false)
                return
            }
            destination = uri
            result.success(true)
            return
        }
        executor.execute {
            var bytes: ByteArray? = null
            var name: String? = null
            try {
                name = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                    ?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
                    ?: "document"
                val buffer = ByteArray(limit + 1)
                try {
                    val stream = contentResolver.openInputStream(uri) ?: throw IllegalStateException()
                    val length = stream.use { input ->
                        var size = 0
                        while (size < buffer.size) {
                            val count = input.read(buffer, size, buffer.size - size)
                            if (count < 0) break
                            if (count == 0) throw IllegalStateException()
                            size += count
                        }
                        size
                    }
                    if (length > limit) throw IllegalArgumentException()
                    bytes = buffer.copyOf(length)
                } finally {
                    buffer.fill(0)
                }
            } catch (_: Exception) {
                bytes?.fill(0)
                bytes = null
            }
            val output = bytes
            val displayName = name
            main.post {
                try {
                    if (!destroyed.get()) {
                        if (output == null) result.error("read_failed", "Document read failed", null)
                        else result.success(mapOf("name" to displayName, "bytes" to output))
                    }
                } finally {
                    output?.fill(0)
                }
            }
        }
    }
}
