package com.scamguard.mobile

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class ScanEvent(
    val id: String = UUID.randomUUID().toString(),
    val createdAt: Long = System.currentTimeMillis(),
    val kind: String,
    val source: String,
    val title: String,
    val content: String,
    val identifier: String = "",
    val level: String,
    val verdict: String = "unknown"
)

object LocalVault {
    private const val keyAlias = "scamguard-local-vault"
    private const val fileName = "local-events.enc"
    private val lock = Any()

    fun events(context: Context): List<ScanEvent> = synchronized(lock) { readEvents(context) }

    fun add(context: Context, event: ScanEvent) = synchronized(lock) {
        val updated = (readEvents(context).filterNot { it.id == event.id } + event)
            .sortedByDescending { it.createdAt }
            .take(150)
        writeEvents(context, updated)
    }

    fun markSpam(context: Context, id: String) = synchronized(lock) {
        val updated = readEvents(context).map {
            if (it.id == id) it.copy(level = "high", verdict = "spam", title = "Помечено вами как спам") else it
        }
        writeEvents(context, updated)
    }

    fun isMarkedSpam(context: Context, number: String): Boolean = synchronized(lock) {
        val suffix = number.filter(Char::isDigit).takeLast(10)
        if (suffix.length < 7) return@synchronized false
        readEvents(context).any {
            it.kind == "call" && it.verdict == "spam" && it.identifier.filter(Char::isDigit).takeLast(10) == suffix
        }
    }

    fun clear(context: Context) = synchronized(lock) { File(context.filesDir, fileName).delete() }

    private fun readEvents(context: Context): List<ScanEvent> {
        val file = File(context.filesDir, fileName)
        if (!file.exists()) return emptyList()
        return runCatching {
            val stored = file.readBytes()
            val ivSize = stored[0].toInt() and 0xff
            val iv = stored.copyOfRange(1, 1 + ivSize)
            val ciphertext = stored.copyOfRange(1 + ivSize, stored.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, iv))
            val array = JSONArray(String(cipher.doFinal(ciphertext), Charsets.UTF_8))
            (0 until array.length()).map { index -> array.getJSONObject(index).toEvent() }
        }.getOrDefault(emptyList())
    }

    private fun writeEvents(context: Context, events: List<ScanEvent>) {
        val array = JSONArray()
        events.forEach { array.put(it.toJson()) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val iv = cipher.iv
        val encrypted = cipher.doFinal(array.toString().toByteArray(Charsets.UTF_8))
        val temp = File(context.filesDir, "$fileName.tmp")
        temp.writeBytes(byteArrayOf(iv.size.toByte()) + iv + encrypted)
        temp.renameTo(File(context.filesDir, fileName))
    }

    private fun secretKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(keyAlias, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build())
            generateKey()
        }
    }

    private fun ScanEvent.toJson() = JSONObject().apply {
        put("id", id); put("createdAt", createdAt); put("kind", kind); put("source", source)
        put("title", title); put("content", content); put("identifier", identifier)
        put("level", level); put("verdict", verdict)
    }

    private fun JSONObject.toEvent() = ScanEvent(
        id = optString("id"), createdAt = optLong("createdAt"), kind = optString("kind"),
        source = optString("source"), title = optString("title"), content = optString("content"),
        identifier = optString("identifier"), level = optString("level"), verdict = optString("verdict")
    )
}
