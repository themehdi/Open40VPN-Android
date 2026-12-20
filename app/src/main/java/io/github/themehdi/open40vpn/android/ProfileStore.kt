// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.themehdi.open40vpn.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

internal class ProfileStore(context: Context) {
    private val file = AtomicFile(context.noBackupFilesDir.resolve("profiles.v1"))
    private val prefs = context.getSharedPreferences("profile_selection", Context.MODE_PRIVATE)
    private val alias = "open40vpn.profiles.v1"
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val catalog: ProfileCatalog
        get() {
            val key = keyStore().getKey(alias, null) as? SecretKey
            if (key != null) return ProfileCatalog(key)
            check(!file.baseFile.exists())
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            generator.init(KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
            return ProfileCatalog(generator.generateKey())
        }

    var selected: Int
        get() = prefs.getInt("index", 0)
        set(value) { prefs.edit().putInt("index", value).apply() }

    fun load(): Pair<List<XmlProfile>, Int>? {
        val bytes = try { file.readFully() } catch (_: java.io.FileNotFoundException) { return null }
        return catalog.decode(bytes)
    }

    fun save(items: List<XmlProfile>, count: Int) {
        val bytes = catalog.encode(items, count)
        val stream = file.startWrite()
        try {
            stream.write(bytes)
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
    }

    fun clear() {
        file.delete()
        check(!file.baseFile.exists())
        keyStore().deleteEntry(alias)
        selected = 0
    }
}
