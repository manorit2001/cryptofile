package org.cryptofile.cryptofile

import android.app.Activity
import android.app.AlertDialog
import android.nfc.NfcAdapter
import android.nfc.tech.IsoDep
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.WindowManager
import android.widget.EditText
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@androidx.annotation.Keep
object CtapNfc {
    private val loaded = try {
        System.loadLibrary("vault_bridge")
        true
    } catch (_: UnsatisfiedLinkError) { false }
    private val lock = Any()
    private val main = Handler(Looper.getMainLooper())
    private var activity: Activity? = null
    private var session: Session? = null
    private var readerSession: Session? = null

    private class Session(val activity: Activity, val adapter: NfcAdapter) {
        val done = CountDownLatch(1)
        var dialog: AlertDialog? = null
        var pin: ByteArray? = null
        var iso: IsoDep? = null
        var connecting = false
    }

    internal fun attach(owner: Activity) = synchronized(lock) { activity = owner }

    internal fun detach(owner: Activity) {
        synchronized(lock) {
            if (activity !== owner) return
            activity = null
        }
        close()
    }

    @JvmStatic fun available(): Boolean = synchronized(lock) {
        try { loaded && activity?.let { NfcAdapter.getDefaultAdapter(it)?.isEnabled } == true }
        catch (_: Exception) { false }
    }

    @JvmStatic fun open(prompt: String): ByteArray? {
        if (Looper.myLooper() == Looper.getMainLooper()) return null
        val current = synchronized(lock) {
            val owner = activity ?: return null
            if (session != null) return null
            val adapter = try { NfcAdapter.getDefaultAdapter(owner) } catch (_: Exception) { null }
            if (adapter == null || !adapter.isEnabled) return null
            Session(owner, adapter).also { session = it }
        }
        main.post {
            synchronized(lock) {
                if (session !== current) return@post
                try {
                    val input = EditText(current.activity).apply {
                        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                        isSingleLine = true
                        importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO
                    }
                    val dialog = AlertDialog.Builder(current.activity)
                        .setTitle(prompt)
                        .setView(input)
                        .setPositiveButton(android.R.string.ok) { _, _ ->
                            synchronized(lock) {
                                if (session !== current) return@setPositiveButton
                                current.pin = input.text.toString().toByteArray(Charsets.UTF_8)
                                input.text.clear()
                                if (current.pin!!.size !in 4..63) {
                                    closeSession(current)
                                    return@setPositiveButton
                                }
                                current.dialog = null
                                try {
                                    current.adapter.enableReaderMode(current.activity, { tag ->
                                        val iso = IsoDep.get(tag) ?: return@enableReaderMode
                                        synchronized(lock) {
                                            if (session !== current || current.connecting || current.iso != null) return@enableReaderMode
                                            current.connecting = true
                                            current.iso = iso
                                        }
                                        try {
                                            iso.connect()
                                            iso.timeout = 10000
                                            synchronized(lock) {
                                                if (session === current) current.done.countDown() else try { iso.close() } catch (_: Exception) {}
                                            }
                                        } catch (_: Exception) {
                                            closeSession(current)
                                        }
                                    }, NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null)
                                    readerSession = current
                                } catch (_: Exception) { closeSession(current) }
                            }
                        }
                        .setNegativeButton(android.R.string.cancel) { _, _ -> closeSession(current) }
                        .setOnCancelListener { closeSession(current) }
                        .create()
                    current.dialog = dialog
                    dialog.window?.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
                    dialog.show()
                } catch (_: Exception) { closeSession(current) }
            }
        }
        try {
            if (!current.done.await(60, TimeUnit.SECONDS)) closeSession(current)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            closeSession(current)
        }
        return synchronized(lock) {
            if (session !== current || current.iso?.isConnected != true) null
            else current.pin.also { current.pin = null }
        }
    }

    @JvmStatic fun exchange(apdu: ByteArray): ByteArray? {
        if (Looper.myLooper() == Looper.getMainLooper()) return null
        val pair = synchronized(lock) {
            val current = session ?: return null
            val iso = current.iso ?: return null
            current to iso
        }
        val response = try { pair.second.transceive(apdu) } catch (_: Exception) {
            closeSession(pair.first)
            return null
        }
        return synchronized(lock) {
            if (session === pair.first && pair.first.iso === pair.second) response
            else { response.fill(0); null }
        }
    }

    @JvmStatic fun close() {
        val current = synchronized(lock) { session } ?: return
        closeSession(current)
    }

    private fun closeSession(current: Session) {
        val iso = synchronized(lock) {
            if (session !== current) return
            session = null
            current.pin?.fill(0)
            current.pin = null
            current.done.countDown()
            current.iso.also { current.iso = null }
        }
        if (iso != null) {
            if (Looper.myLooper() == Looper.getMainLooper()) {
                Thread { try { iso.close() } catch (_: Exception) {} }.start()
            } else {
                try { iso.close() } catch (_: Exception) {}
            }
        }
        main.post {
            current.dialog?.dismiss()
            current.dialog = null
            synchronized(lock) {
                if (readerSession === current) {
                    readerSession = null
                    try { current.adapter.disableReaderMode(current.activity) } catch (_: Exception) {}
                }
            }
        }
    }
}
