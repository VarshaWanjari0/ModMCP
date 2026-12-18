package com.modmcp.app.core.sign

import android.content.Context
import com.android.apksig.ApkSigner
import com.android.apksig.ApkVerifier
import com.reandroid.apk.AndroidFrameworks
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.jar.JarFile
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

object ApkSignerHelper {

    private val MIN_SDK_REGEX = Regex("""minSdkVersion\s*=\s*"(\d+)"""")
    private val TARGET_SDK_REGEX = Regex("""targetSdkVersion\s*=\s*"(\d+)"""")

    private val frameworkTable: TableBlock? by lazy {
        runCatching {
            (AndroidFrameworks.getBestMatch(34) ?: AndroidFrameworks.getLatest())?.tableBlock
        }.getOrNull()
    }

    private fun parseSdkVersionsFromManifestBytes(bytes: ByteArray): Pair<Int?, Int?> {
        return runCatching {
            val table = TableBlock().apply { getOrCreatePackage(0x7f, "tmp.verify") }
            frameworkTable?.let { runCatching { table.addFramework(it) } }
            val pkg = table.pickOne(0x7f)
            val manifest = AndroidManifestBlock().apply {
                if (pkg != null) setPackageBlock(pkg)
                readBytes(ByteArrayInputStream(bytes))
                if (pkg != null) setPackageBlock(pkg)
            }
            val xml = manifest.serializeToXml()
            val min = MIN_SDK_REGEX.find(xml)?.groupValues?.getOrNull(1)?.toIntOrNull()
            val target = TARGET_SDK_REGEX.find(xml)?.groupValues?.getOrNull(1)?.toIntOrNull()
            min to target
        }.getOrDefault(null to null)
    }

    private fun extractMinSdkVersion(inputApk: File): Int {
        return ZipFile(inputApk).use { zf ->
            val manifestEntry = zf.getEntry("AndroidManifest.xml")
                ?: throw IllegalStateException(
                    "APK is missing AndroidManifest.xml (${zf.size()} entries in ${inputApk.name})"
                )
            val bytes = zf.getInputStream(manifestEntry).use { it.readBytes() }
            parseSdkVersionsFromManifestBytes(bytes).first?.coerceIn(1, 36) ?: 21
        }
    }

    fun sign(context: Context, inputApk: File, outputApk: File) {
        val minSdk = extractMinSdkVersion(inputApk)
        val key = KeyManager.getOrCreateKey(context)
        val signerConfig = ApkSigner.SignerConfig.Builder(
            "MODMCP",
            key.privateKey,
            listOf(key.certificate)
        ).build()

        outputApk.parentFile?.mkdirs()
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(inputApk)
            .setOutputApk(outputApk)
            .setMinSdkVersion(minSdk)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(minSdk >= 28)
            .setCreatedBy("ModMCP Studio")
            .build()
            .sign()
    }

    private fun verifyV1ViaJar(apkFile: File): Pair<Boolean, List<X509Certificate>> {
        return runCatching {
            JarFile(apkFile, true).use { jf ->
                val buf = ByteArray(16384)
                var foundCerts: List<X509Certificate> = emptyList()
                val en = jf.entries()
                while (en.hasMoreElements()) {
                    val je = en.nextElement()
                    if (je.isDirectory || je.name.startsWith("META-INF/")) continue
                    jf.getInputStream(je).use { ins ->
                        while (ins.read(buf) > 0) {
                            // consume stream to trigger JAR digest verification
                        }
                    }
                    val certs = je.certificates?.filterIsInstance<X509Certificate>().orEmpty()
                    if (certs.isEmpty()) return@runCatching false to emptyList()
                    if (foundCerts.isEmpty()) foundCerts = certs
                }
                (foundCerts.isNotEmpty()) to foundCerts
            }
        }.getOrDefault(false to emptyList())
    }

    fun verifyApk(apkFile: File): JSONObject {
        var verified = false
        var v1 = false
        var v2 = false
        var v3 = false
        var certs: List<X509Certificate> = emptyList()
        val errArr = JSONArray()

        try {
            val res = ApkVerifier.Builder(apkFile).build().verify()
            verified = res.isVerified
            v1 = res.isVerifiedUsingV1Scheme
            v2 = res.isVerifiedUsingV2Scheme
            v3 = res.isVerifiedUsingV3Scheme
            certs = res.signerCertificates
            res.errors.forEach { errArr.put(it.toString()) }
        } catch (t: Throwable) {
            // On Android < 12 (API < 31), apksig's V1 ASN.1 parser calls BigInteger.intValueExact().
            // Fallback cleanly: verify V2/V3 via minCheckedPlatformVersion=24 and V1 via native JarFile.
            val v2Res = runCatching {
                ApkVerifier.Builder(apkFile).setMinCheckedPlatformVersion(24).build().verify()
            }.getOrNull()
            val (jarV1Ok, jarCerts) = verifyV1ViaJar(apkFile)
            if (v2Res != null) {
                v2 = v2Res.isVerifiedUsingV2Scheme
                v3 = v2Res.isVerifiedUsingV3Scheme
                v1 = jarV1Ok
                verified = v2Res.isVerified || jarV1Ok
                certs = v2Res.signerCertificates.ifEmpty { jarCerts }
                if (!verified) v2Res.errors.forEach { errArr.put(it.toString()) }
            } else {
                v1 = jarV1Ok
                verified = jarV1Ok
                certs = jarCerts
                if (!verified) errArr.put(t.message ?: t.javaClass.simpleName)
            }
        }

        val certsArr = JSONArray()
        val sha256 = MessageDigest.getInstance("SHA-256")
        for (cert in certs) {
            val digest = sha256.digest(cert.encoded).joinToString(":") { "%02X".format(it) }
            certsArr.put(
                JSONObject()
                    .put("subject", cert.subjectX500Principal.name)
                    .put("sha256", digest)
            )
        }

        var minSdk: Int? = null
        var targetSdk: Int? = null
        var arscStored = false
        var arscAligned4 = false
        var storedSoCount = 0
        var storedSoAligned16k = 0
        var entryCount = 0

        ZipFile(apkFile).use { zf ->
            entryCount = zf.size()
            zf.getEntry("AndroidManifest.xml")?.let { me ->
                val bytes = zf.getInputStream(me).use { it.readBytes() }
                val (mn, tg) = parseSdkVersionsFromManifestBytes(bytes)
                minSdk = mn
                targetSdk = tg
            }
            zf.getEntry("resources.arsc")?.let { ae ->
                arscStored = (ae.method == ZipEntry.STORED)
            }
            val en = zf.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                if (!e.isDirectory && e.name.endsWith(".so") && e.method == ZipEntry.STORED) {
                    storedSoCount++
                }
            }
        }

        // Inspect actual LFH data offsets directly for 4B & 16KB ZIP alignment
        RandomAccessFile(apkFile, "r").use { raf ->
            val len = raf.length()
            val tailSize = minOf(len, 65557L).toInt()
            if (tailSize >= 22) {
                val tail = ByteArray(tailSize)
                raf.seek(len - tailSize); raf.readFully(tail)
                var eocdOff = -1
                for (i in tailSize - 22 downTo 0) {
                    if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4B.toByte() &&
                        tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
                    ) {
                        val cLen = (tail[i + 20].toInt() and 0xFF) or ((tail[i + 21].toInt() and 0xFF) shl 8)
                        if (i + 22 + cLen == tailSize) { eocdOff = i; break }
                    }
                }
                if (eocdOff >= 0) {
                    val eBuf = ByteBuffer.wrap(tail, eocdOff, 22).slice().order(ByteOrder.LITTLE_ENDIAN)
                    val cdSize = eBuf.getInt(12).toLong() and 0xFFFFFFFFL
                    val cdOff = eBuf.getInt(16).toLong() and 0xFFFFFFFFL
                    if (cdSize in 46L..(32L * 1024L * 1024L) && cdOff >= 0 && cdOff + cdSize <= len) {
                        val cd = ByteArray(cdSize.toInt())
                        raf.seek(cdOff); raf.readFully(cd)
                        val cBuf = ByteBuffer.wrap(cd).order(ByteOrder.LITTLE_ENDIAN)
                        var p = 0
                        while (p + 46 <= cd.size && cBuf.getInt(p) == 0x02014B50) {
                            val method = cBuf.getShort(p + 10).toInt() and 0xFFFF
                            val nLen = cBuf.getShort(p + 28).toInt() and 0xFFFF
                            val exLen = cBuf.getShort(p + 30).toInt() and 0xFFFF
                            val cmLen = cBuf.getShort(p + 32).toInt() and 0xFFFF
                            val lfhOff = cBuf.getInt(p + 42).toLong() and 0xFFFFFFFFL
                            val name = String(cd, p + 46, nLen, Charsets.UTF_8)
                            if (method == ZipEntry.STORED && (name == "resources.arsc" || name.endsWith(".so"))) {
                                raf.seek(lfhOff + 26)
                                val lb = ByteArray(4); raf.readFully(lb)
                                val lN = (lb[0].toInt() and 0xFF) or ((lb[1].toInt() and 0xFF) shl 8)
                                val lEx = (lb[2].toInt() and 0xFF) or ((lb[3].toInt() and 0xFF) shl 8)
                                val dataOff = lfhOff + 30L + lN + lEx
                                if (name == "resources.arsc") {
                                    arscAligned4 = (dataOff % 4L) == 0L
                                } else if (name.endsWith(".so") && dataOff % 16384L == 0L) {
                                    storedSoAligned16k++
                                }
                            }
                            p += 46 + nLen + exLen + cmLen
                        }
                    }
                }
            }
        }

        return JSONObject()
            .put("verified", verified)
            .put("v1Scheme", v1)
            .put("v2Scheme", v2)
            .put("v3Scheme", v3)
            .put("sizeBytes", apkFile.length())
            .put("entryCount", entryCount)
            .put("minSdkVersion", minSdk ?: JSONObject.NULL)
            .put("targetSdkVersion", targetSdk ?: JSONObject.NULL)
            .put("arscStored", arscStored)
            .put("arscAligned4", arscAligned4)
            .put("storedSoCount", storedSoCount)
            .put("storedSoAligned16k", storedSoAligned16k)
            .put("signers", certsArr)
            .put("errors", errArr)
    }
}
