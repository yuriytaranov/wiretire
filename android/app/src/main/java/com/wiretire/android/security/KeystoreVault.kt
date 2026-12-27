package com.wiretire.android.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Seals WireTire device private keys (device.key, ca.key, and awg_keys) using Android Keystore
 * AES-256-GCM so key material is backed by hardware/OS keystore and never stored in SharedPreferences,
 * backups (allowBackup=false), or external storage.
 */
object KeystoreVault {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "wiretire_device_secrets_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_IV_LEN = 12
    private const val GCM_TAG_BITS = 128

    private val secretFilenames = listOf("device.key", "ca.key")

    fun runtimeConfigDir(context: Context): File {
        val dir = File(context.filesDir, "wiretire_profile")
        if (!dir.exists()) {
            dir.mkdirs()
        }
        return dir
    }

    private fun vaultDir(context: Context): File {
        val dir = File(context.filesDir, "wiretire_vault")
        if (!dir.exists()) {
            dir.mkdirs()
        }
        return dir
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        kg.init(spec)
        return kg.generateKey()
    }

    private fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plain)
        return ByteArray(iv.size + ct.size).apply {
            System.arraycopy(iv, 0, this, 0, iv.size)
            System.arraycopy(ct, 0, this, iv.size, ct.size)
        }
    }

    private fun decrypt(blob: ByteArray): ByteArray {
        require(blob.size > GCM_IV_LEN + 16) { "encrypted vault blob truncated" }
        val iv = blob.copyOfRange(0, GCM_IV_LEN)
        val ct = blob.copyOfRange(GCM_IV_LEN, blob.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ct)
    }

    /**
     * Encrypts any newly generated private keys in runtimeConfigDir into the Keystore-backed vault.
     */
    @Synchronized
    fun sealSecrets(context: Context) {
        val cfgDir = runtimeConfigDir(context)
        val vDir = vaultDir(context)
        for (name in secretFilenames) {
            val plainFile = File(cfgDir, name)
            if (plainFile.exists() && plainFile.length() > 0) {
                val enc = encrypt(plainFile.readBytes())
                File(vDir, "$name.enc").writeBytes(enc)
            }
        }
        val awgDir = File(cfgDir, "awg_keys")
        val vAwgDir = File(vDir, "awg_keys").apply { mkdirs() }
        awgDir.listFiles()?.filter { it.isFile && it.name.endsWith(".key") }?.forEach { f ->
            File(vAwgDir, "${f.name}.enc").writeBytes(encrypt(f.readBytes()))
        }
    }

    /**
     * Restores Keystore-sealed private keys into the app-private runtime directory if needed.
     */
    @Synchronized
    fun unsealSecretsIfNeeded(context: Context) {
        val cfgDir = runtimeConfigDir(context)
        val vDir = vaultDir(context)
        for (name in secretFilenames) {
            val plainFile = File(cfgDir, name)
            val encFile = File(vDir, "$name.enc")
            if (!plainFile.exists() && encFile.exists()) {
                runCatching { plainFile.writeBytes(decrypt(encFile.readBytes())) }
            }
        }
        val vAwgDir = File(vDir, "awg_keys")
        val awgDir = File(cfgDir, "awg_keys").apply { mkdirs() }
        vAwgDir.listFiles()?.filter { it.isFile && it.name.endsWith(".key.enc") }?.forEach { enc ->
            val target = File(awgDir, enc.name.removeSuffix(".enc"))
            if (!target.exists()) {
                runCatching { target.writeBytes(decrypt(enc.readBytes())) }
            }
        }
    }

    fun isVaultBacked(context: Context): Boolean {
        val vDir = vaultDir(context)
        return File(vDir, "device.key.enc").exists()
    }

    @Synchronized
    fun removeLocalCaSecret(context: Context) {
        File(runtimeConfigDir(context), "ca.key").delete()
        File(vaultDir(context), "ca.key.enc").delete()
    }

    /**
     * Clears only the local WireTire network profile and Keystore-sealed private keys
     * (preserving device-wide app policy preferences).
     */
    @Synchronized
    fun clearProfile(context: Context) {
        runtimeConfigDir(context).deleteRecursively()
        vaultDir(context).deleteRecursively()
        runtimeConfigDir(context).mkdirs()
        vaultDir(context).mkdirs()
    }
}
