package com.modmcp.app.core.native

import com.modmcp.app.core.elf.ElfPatcher
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Pure-Kotlin Unity IL2CPP `global-metadata.dat` + `libil2cpp.so` (arm64-v8a) inspector & method resolver.
 * - Supports Unity 5.3 through Unity 6+ (metadata v16..v108+, including v24.x, v27-v31, v35, v38, v39).
 * - Decodes versioned headers, v35+ compact string literals, and v38+ variable-width index tables.
 * - Scans `libil2cpp.so` `.rela.dyn` + `.data*` sections for `Il2CppCodeGenModule` tables to resolve
 *   exact `vaddrHex` and `fileOffsetHex` for C# methods without external dependencies.
 */
object Il2CppParser {

    private const val SANITY = 0xFAB11BAF.toInt()
    private const val R_AARCH64_RELATIVE = 1027L
    private const val SHT_RELA = 4L

    private data class SectionMeta(
        val offset: Int,
        val size: Int,
        val count: Int = 0
    ) {
        fun validIn(fileLen: Long): Boolean =
            offset > 0 && size > 0 && offset.toLong() + size.toLong() <= fileLen
    }

    data class MetadataHeader(
        val version: Int,
        val isVarHeader: Boolean,
        val stringLiteralOffset: Int,
        val stringLiteralSize: Int,
        val stringLiteralCount: Int,
        val stringLiteralDataOffset: Int,
        val stringLiteralDataSize: Int,
        val stringOffset: Int,
        val stringSize: Int,
        val methodsOffset: Int,
        val methodsSize: Int,
        val methodsCount: Int,
        val parametersOffset: Int,
        val parametersSize: Int,
        val parametersCount: Int,
        val fieldsOffset: Int,
        val fieldsSize: Int,
        val fieldsCount: Int,
        val genericContainersOffset: Int,
        val genericContainersSize: Int,
        val genericContainersCount: Int,
        val interfaceOffsetsOffset: Int,
        val interfaceOffsetsSize: Int,
        val interfaceOffsetsCount: Int,
        val typeDefinitionsOffset: Int,
        val typeDefinitionsSize: Int,
        val typeDefinitionsCount: Int,
        val imagesOffset: Int,
        val imagesSize: Int,
        val imagesCount: Int
    )

    private data class VarWidths(
        val typeDef: Int,
        val type: Int,
        val paramDef: Int,
        val genericContainer: Int
    )

    private data class ImageInfo(
        val name: String,
        val typeStart: Int,
        val typeCount: Int
    )

    private data class ModulePointers(
        val imageName: String,
        val methodCount: Int,
        val pointersVaddr: Long
    )

    private fun indexWidth(count: Int): Int = when {
        count < 0 -> 4
        count <= 0xFF -> 1
        count <= 0xFFFF -> 2
        else -> 4
    }

    private fun readVarIndex(bb: ByteBuffer, pos: Int, width: Int): Int = when (width) {
        1 -> {
            val v = bb.get(pos).toInt() and 0xFF
            if (v == 0xFF) -1 else v
        }
        2 -> {
            val v = bb.getShort(pos).toInt() and 0xFFFF
            if (v == 0xFFFF) -1 else v
        }
        else -> bb.getInt(pos)
    }

    private fun readSection(bb: ByteBuffer, index: Int, hasCount: Boolean): SectionMeta {
        val step = if (hasCount) 12 else 8
        val off = 8 + index * step
        if (off + step > bb.limit()) return SectionMeta(0, 0, 0)
        val secOff = bb.getInt(off)
        val secSize = bb.getInt(off + 4)
        val secCount = if (hasCount) bb.getInt(off + 8) else 0
        return SectionMeta(secOff, secSize, secCount)
    }

    private fun readHeader(raf: RandomAccessFile): MetadataHeader {
        val fileLen = raf.length()
        val hdrSize = minOf(fileLen, 1024L).toInt()
        require(hdrSize >= 184) { "global-metadata.dat too small" }
        val hdrBytes = ByteArray(hdrSize)
        raf.seek(0)
        raf.readFully(hdrBytes)
        val bb = ByteBuffer.wrap(hdrBytes).order(ByteOrder.LITTLE_ENDIAN)
        val sanity = bb.getInt(0)
        require(sanity == SANITY) {
            "Invalid IL2CPP metadata magic 0x${Integer.toHexString(sanity)} (expected 0xFAB11BAF — metadata may be encrypted/obfuscated)"
        }
        val ver = bb.getInt(4)
        val hasCount = ver >= 38

        // Sequential section layout (indices 0..19 are invariant across v16..v108+)
        val strLit = readSection(bb, 0, hasCount)
        val strLitData = readSection(bb, 1, hasCount)
        val strSec = readSection(bb, 2, hasCount)
        val methodsSec = readSection(bb, 5, hasCount)
        val paramsSec = readSection(bb, 10, hasCount)
        val fieldsSec = readSection(bb, 11, hasCount)
        val genContSec = readSection(bb, 14, hasCount)
        val ifaceOffSec = readSection(bb, 18, hasCount)
        val typeDefSec = readSection(bb, 19, hasCount)

        // Images section index shifts cleanly by version:
        // - v16..23: idx 21 (rgctxEntries is at 20)
        // - v24: idx 20 (v24.2..24.5) or idx 21 (v24.0..24.1) -> auto-detected
        // - v25..103: idx 20
        // - v104+: idx 21 (typeInlineArrays is at 20)
        val imagesSec = when {
            ver >= 104 -> readSection(bb, 21, hasCount)
            ver >= 25 -> readSection(bb, 20, hasCount)
            ver < 24 -> readSection(bb, 21, hasCount)
            else -> {
                val c20 = readSection(bb, 20, false)
                val c21 = readSection(bb, 21, false)
                detectV24ImagesSection(raf, fileLen, strSec, c20, c21)
            }
        }

        return MetadataHeader(
            version = ver,
            isVarHeader = hasCount,
            stringLiteralOffset = strLit.offset, stringLiteralSize = strLit.size, stringLiteralCount = strLit.count,
            stringLiteralDataOffset = strLitData.offset, stringLiteralDataSize = strLitData.size,
            stringOffset = strSec.offset, stringSize = strSec.size,
            methodsOffset = methodsSec.offset, methodsSize = methodsSec.size, methodsCount = methodsSec.count,
            parametersOffset = paramsSec.offset, parametersSize = paramsSec.size, parametersCount = paramsSec.count,
            fieldsOffset = fieldsSec.offset, fieldsSize = fieldsSec.size, fieldsCount = fieldsSec.count,
            genericContainersOffset = genContSec.offset, genericContainersSize = genContSec.size, genericContainersCount = genContSec.count,
            interfaceOffsetsOffset = ifaceOffSec.offset, interfaceOffsetsSize = ifaceOffSec.size, interfaceOffsetsCount = ifaceOffSec.count,
            typeDefinitionsOffset = typeDefSec.offset, typeDefinitionsSize = typeDefSec.size, typeDefinitionsCount = typeDefSec.count,
            imagesOffset = imagesSec.offset, imagesSize = imagesSec.size, imagesCount = imagesSec.count
        )
    }

    private fun detectV24ImagesSection(
        raf: RandomAccessFile,
        fileLen: Long,
        strSec: SectionMeta,
        c20: SectionMeta,
        c21: SectionMeta
    ): SectionMeta {
        if (!strSec.validIn(fileLen) || strSec.size > 32 * 1024 * 1024) return c20
        val strBuf = ByteArray(strSec.size)
        raf.seek(strSec.offset.toLong())
        raf.readFully(strBuf)

        fun scoreCandidate(sec: SectionMeta): Int {
            if (!sec.validIn(fileLen) || sec.size < 32) return -1
            for (stride in intArrayOf(40, 32)) {
                if (sec.size % stride != 0) continue
                val n = minOf(8, sec.size / stride)
                val buf = ByteArray(n * stride)
                raf.seek(sec.offset.toLong())
                raf.readFully(buf)
                val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
                var dllHits = 0
                for (i in 0 until n) {
                    val s = readStringAt(strBuf, bb.getInt(i * stride))
                    if (s.endsWith(".dll", ignoreCase = true) && s.length in 5..120) dllHits++
                }
                if (dllHits > 0) return dllHits
            }
            return -1
        }
        return if (scoreCandidate(c21) > scoreCandidate(c20)) c21 else c20
    }

    private fun computeVarWidths(hdr: MetadataHeader): VarWidths {
        if (hdr.version < 38) return VarWidths(typeDef = 4, type = 4, paramDef = 4, genericContainer = 4)
        val typeDefW = indexWidth(hdr.typeDefinitionsCount)
        val genContW = indexWidth(hdr.genericContainersCount)
        val paramW = if (hdr.version >= 39) indexWidth(hdr.parametersCount) else 4
        val rawTypeW = when {
            hdr.interfaceOffsetsCount > 0 && hdr.interfaceOffsetsSize > 0 ->
                (hdr.interfaceOffsetsSize / hdr.interfaceOffsetsCount) - 4
            hdr.fieldsCount > 0 && hdr.fieldsSize > 0 ->
                (hdr.fieldsSize / hdr.fieldsCount) - 8
            else -> 4
        }
        val typeW = if (rawTypeW == 1 || rawTypeW == 2 || rawTypeW == 4) rawTypeW else 4
        return VarWidths(typeDef = typeDefW, type = typeW, paramDef = paramW, genericContainer = genContW)
    }

    private fun readStringAt(strTable: ByteArray, index: Int): String {
        if (index < 0 || index >= strTable.size) return ""
        var end = index
        while (end < strTable.size && strTable[end].toInt() != 0) end++
        return String(strTable, index, end - index, Charsets.UTF_8)
    }

    private fun isPrintableName(s: String): Boolean =
        s.isNotEmpty() && s.all { it.code in 32..126 }

    fun inspectAndSearch(
        metadataFile: File,
        libIl2CppFile: File? = null,
        query: String? = null,
        scope: String = "all",
        limit: Int = 80
    ): JSONObject {
        RandomAccessFile(metadataFile, "r").use { raf ->
            val hdr = readHeader(raf)
            val fileLen = raf.length()
            val widths = computeVarWidths(hdr)
            val supportedVersion = hdr.version in 16..120

            val strTable = if (
                hdr.stringOffset > 0 && hdr.stringSize > 0 &&
                hdr.stringOffset.toLong() + hdr.stringSize <= fileLen &&
                hdr.stringSize <= 32 * 1024 * 1024
            ) {
                ByteArray(hdr.stringSize).also {
                    raf.seek(hdr.stringOffset.toLong())
                    raf.readFully(it)
                }
            } else ByteArray(0)

            val q = query?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
            val sc = scope.lowercase().trim()
            val maxHits = limit.coerceIn(1, 300)

            val typeMatches = JSONArray()
            val methodMatches = JSONArray()
            val stringLitMatches = JSONArray()
            val stringTableMatches = JSONArray()

            var typeCount = 0
            var methodCount = 0
            var fieldCount = 0
            var images: List<ImageInfo> = emptyList()
            var soResolver: Arm64CodeGenResolver? = null

            if (supportedVersion && strTable.isNotEmpty()) {
                val tdValid = hdr.typeDefinitionsOffset > 0 && hdr.typeDefinitionsSize > 0 &&
                    hdr.typeDefinitionsOffset.toLong() + hdr.typeDefinitionsSize <= fileLen
                val typeStride = if (!tdValid) 0 else if (hdr.version >= 38 && hdr.typeDefinitionsCount > 0) {
                    hdr.typeDefinitionsSize / hdr.typeDefinitionsCount
                } else {
                    listOf(88, 92, 96, 100, 104, 108, 112, 84, 80).firstOrNull { stride ->
                        if (hdr.typeDefinitionsSize % stride != 0) return@firstOrNull false
                        val samples = minOf(6, hdr.typeDefinitionsSize / stride)
                        if (samples <= 0) return@firstOrNull false
                        raf.seek(hdr.typeDefinitionsOffset.toLong())
                        val buf = ByteArray(stride * samples)
                        raf.readFully(buf)
                        val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
                        var valid = 0
                        for (k in 0 until samples) {
                            val nIdx = bb.getInt(k * stride)
                            val nsIdx = bb.getInt(k * stride + 4)
                            val tn = readStringAt(strTable, nIdx)
                            val tns = readStringAt(strTable, nsIdx)
                            if (nIdx in 0 until strTable.size && nsIdx in 0 until strTable.size &&
                                isPrintableName(tn) && tns.all { it.code in 32..126 }
                            ) valid++
                        }
                        valid == samples
                    } ?: 88
                }

                typeCount = when {
                    !tdValid -> 0
                    hdr.version >= 38 && hdr.typeDefinitionsCount > 0 -> hdr.typeDefinitionsCount
                    typeStride > 0 -> hdr.typeDefinitionsSize / typeStride
                    else -> 0
                }

                val tdBuf = if (
                    tdValid && typeCount > 0 && typeStride >= 8 &&
                    hdr.typeDefinitionsSize <= 48 * 1024 * 1024
                ) {
                    ByteArray(hdr.typeDefinitionsSize).also {
                        raf.seek(hdr.typeDefinitionsOffset.toLong())
                        raf.readFully(it)
                    }
                } else null

                val mValid = hdr.methodsOffset > 0 && hdr.methodsSize > 0 &&
                    hdr.methodsOffset.toLong() + hdr.methodsSize <= fileLen
                val methodStride = if (!mValid) 0 else if (hdr.version >= 38 && hdr.methodsCount > 0) {
                    hdr.methodsSize / hdr.methodsCount
                } else {
                    val candidates = when {
                        hdr.version >= 31 -> listOf(36, 32)
                        hdr.version >= 25 -> listOf(32, 36)
                        hdr.version == 24 -> listOf(32, 52, 56)
                        else -> listOf(56, 52)
                    }
                    candidates.firstOrNull { stride ->
                        if (hdr.methodsSize % stride != 0) return@firstOrNull false
                        val samples = minOf(8, hdr.methodsSize / stride)
                        if (samples <= 0) return@firstOrNull false
                        raf.seek(hdr.methodsOffset.toLong())
                        val buf = ByteArray(stride * samples)
                        raf.readFully(buf)
                        val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
                        var hits = 0
                        for (k in 0 until samples) {
                            val off = k * stride
                            val nIdx = bb.getInt(off)
                            val dType = bb.getInt(off + 4)
                            val tok = bb.getInt(off + stride - 12)
                            if (nIdx in 0 until strTable.size &&
                                isPrintableName(readStringAt(strTable, nIdx)) &&
                                (typeCount == 0 || dType in 0 until typeCount) &&
                                (tok ushr 24) == 0x06
                            ) hits++
                        }
                        hits == samples
                    } ?: candidates.firstOrNull { hdr.methodsSize % it == 0 } ?: 32
                }

                methodCount = when {
                    !mValid -> 0
                    hdr.version >= 38 && hdr.methodsCount > 0 -> hdr.methodsCount
                    methodStride > 0 -> hdr.methodsSize / methodStride
                    else -> 0
                }

                fieldCount = when {
                    hdr.fieldsSize <= 0 -> 0
                    hdr.version >= 38 && hdr.fieldsCount > 0 -> hdr.fieldsCount
                    hdr.version <= 24 && hdr.fieldsSize % 16 == 0 && hdr.fieldsSize % 12 != 0 -> hdr.fieldsSize / 16
                    else -> hdr.fieldsSize / 12
                }

                images = parseImages(raf, fileLen, hdr, widths, strTable)

                if ((sc == "all" || sc == "types" || sc == "classes") && tdBuf != null && q != null) {
                    val bb = ByteBuffer.wrap(tdBuf).order(ByteOrder.LITTLE_ENDIAN)
                    for (i in 0 until typeCount) {
                        if (typeMatches.length() >= maxHits) break
                        val base = i * typeStride
                        if (base + 8 > tdBuf.size) break
                        val name = readStringAt(strTable, bb.getInt(base))
                        val ns = readStringAt(strTable, bb.getInt(base + 4))
                        val full = if (ns.isEmpty()) name else "$ns.$name"
                        if (full.lowercase().contains(q)) {
                            val imgName = findImageForType(images, i)?.name ?: ""
                            typeMatches.put(
                                JSONObject()
                                    .put("typeIndex", i)
                                    .put("assembly", imgName)
                                    .put("name", full)
                            )
                        }
                    }
                }

                soResolver = if (libIl2CppFile != null && libIl2CppFile.exists() && images.isNotEmpty()) {
                    runCatching { buildArm64CodeGenResolver(libIl2CppFile, images.map { it.name }) }.getOrNull()
                } else null

                if ((sc == "all" || sc == "methods") && mValid && methodCount > 0 && methodStride >= 16 + widths.typeDef && q != null &&
                    hdr.methodsSize <= 64 * 1024 * 1024
                ) {
                    val mBuf = ByteArray(hdr.methodsSize)
                    raf.seek(hdr.methodsOffset.toLong())
                    raf.readFully(mBuf)
                    val bb = ByteBuffer.wrap(mBuf).order(ByteOrder.LITTLE_ENDIAN)
                    val tdBb = tdBuf?.let { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN) }

                    for (i in 0 until methodCount) {
                        if (methodMatches.length() >= maxHits) break
                        val base = i * methodStride
                        if (base + methodStride > mBuf.size) break
                        val nameIdx = bb.getInt(base)
                        val mName = readStringAt(strTable, nameIdx)
                        if (mName.isNotEmpty() && mName.lowercase().contains(q)) {
                            val declaringTypeIdx = readVarIndex(bb, base + 4, widths.typeDef)
                            val token = bb.getInt(base + methodStride - 12)
                            val paramCount = bb.getShort(base + methodStride - 2).toInt() and 0xFFFF

                            val ownerClass = if (declaringTypeIdx in 0 until typeCount && tdBb != null && typeStride >= 8) {
                                val tb = declaringTypeIdx * typeStride
                                val cn = readStringAt(strTable, tdBb.getInt(tb))
                                val cns = readStringAt(strTable, tdBb.getInt(tb + 4))
                                if (cns.isEmpty()) cn else "$cns.$cn"
                            } else ""
                            val ownerAsm = if (declaringTypeIdx in 0 until typeCount) {
                                findImageForType(images, declaringTypeIdx)?.name ?: ""
                            } else ""

                            val mObj = JSONObject()
                                .put("methodDefIndex", i)
                                .put("assembly", ownerAsm)
                                .put("declaringType", ownerClass)
                                .put("name", mName)
                                .put("token", "0x" + Integer.toHexString(token))
                                .put("paramCount", paramCount)

                            if (soResolver != null && ownerAsm.isNotEmpty() && (token and 0xFF000000.toInt()) == 0x06000000) {
                                val ridIdx = (token and 0x00FFFFFF) - 1
                                val resolved = soResolver.resolveMethod(ownerAsm, ridIdx)
                                if (resolved != null) {
                                    mObj.put("vaddrHex", "0x" + java.lang.Long.toHexString(resolved.first))
                                    mObj.put("fileOffsetHex", "0x" + java.lang.Long.toHexString(resolved.second))
                                }
                            }
                            methodMatches.put(mObj)
                        }
                    }
                }
            }

            if ((sc == "all" || sc == "strings") && q != null && strTable.isNotEmpty()) {
                var pos = 0
                while (pos < strTable.size && stringTableMatches.length() < maxHits) {
                    var end = pos
                    while (end < strTable.size && strTable[end].toInt() != 0) end++
                    if (end > pos) {
                        val s = String(strTable, pos, end - pos, Charsets.UTF_8)
                        if (s.lowercase().contains(q)) {
                            stringTableMatches.put(
                                JSONObject()
                                    .put("stringOffset", pos)
                                    .put("value", if (s.length > 240) s.take(240) + "..." else s)
                            )
                        }
                    }
                    pos = end + 1
                }
            }

            if ((sc == "all" || sc == "strings") && q != null &&
                hdr.stringLiteralOffset > 0 && hdr.stringLiteralSize > 0 &&
                hdr.stringLiteralDataOffset > 0 && hdr.stringLiteralDataSize > 0 &&
                hdr.stringLiteralOffset.toLong() + hdr.stringLiteralSize <= fileLen &&
                hdr.stringLiteralDataOffset.toLong() + hdr.stringLiteralDataSize <= fileLen
            ) {
                val litEntries = ByteArray(hdr.stringLiteralSize.coerceAtMost(16 * 1024 * 1024))
                raf.seek(hdr.stringLiteralOffset.toLong()); raf.readFully(litEntries)
                val litData = ByteArray(hdr.stringLiteralDataSize.coerceAtMost(32 * 1024 * 1024))
                raf.seek(hdr.stringLiteralDataOffset.toLong()); raf.readFully(litData)

                val bb = ByteBuffer.wrap(litEntries).order(ByteOrder.LITTLE_ENDIAN)
                if (hdr.version >= 35) {
                    // Unity 6 (v35+): each Il2CppStringLiteral is 4 bytes (dataIndex only); length is delta to next entry
                    val litCount = if (hdr.version >= 38 && hdr.stringLiteralCount > 0) {
                        minOf(hdr.stringLiteralCount, litEntries.size / 4)
                    } else {
                        litEntries.size / 4
                    }
                    for (i in 0 until litCount) {
                        if (stringLitMatches.length() >= maxHits) break
                        val startIdx = bb.getInt(i * 4)
                        val endIdx = if (i + 1 < litCount) bb.getInt((i + 1) * 4) else litData.size
                        val len = endIdx - startIdx
                        if (len in 1..4096 && startIdx >= 0 && endIdx <= litData.size) {
                            val s = String(litData, startIdx, len, Charsets.UTF_8)
                            if (s.lowercase().contains(q)) {
                                stringLitMatches.put(
                                    JSONObject().put("literalIndex", i)
                                        .put("value", if (s.length > 240) s.take(240) + "..." else s)
                                )
                            }
                        }
                    }
                } else {
                    // Unity v16..v34: each Il2CppStringLiteral is 8 bytes (uint32 length, int32 dataIndex)
                    val litCount = litEntries.size / 8
                    for (i in 0 until litCount) {
                        if (stringLitMatches.length() >= maxHits) break
                        val len = bb.getInt(i * 8)
                        val dataIdx = bb.getInt(i * 8 + 4)
                        if (len in 1..4096 && dataIdx >= 0 && dataIdx + len <= litData.size) {
                            val s = String(litData, dataIdx, len, Charsets.UTF_8)
                            if (s.lowercase().contains(q)) {
                                stringLitMatches.put(
                                    JSONObject().put("literalIndex", i)
                                        .put("value", if (s.length > 240) s.take(240) + "..." else s)
                                )
                            }
                        }
                    }
                }
            }

            val result = JSONObject()
                .put("metadataVersion", hdr.version)
                .put("supportedStructTables", supportedVersion && (typeCount > 0 || images.isNotEmpty()))
                .put("imageCount", images.size)
                .put("typeCount", typeCount)
                .put("methodCount", methodCount)
                .put("fieldCount", fieldCount)
                .put("soMethodResolverActive", soResolver != null)
                .put("resolvedCodeGenModules", soResolver?.moduleCount() ?: 0)
                .put("typeMatches", typeMatches)
                .put("methodMatches", methodMatches)
                .put("stringLiteralMatches", stringLitMatches)
                .put("stringTableMatches", stringTableMatches)

            if (!supportedVersion) {
                result.put(
                    "warning",
                    "Unsupported IL2CPP metadata version v${hdr.version} (supported: v16-v120); string tables remain searchable."
                )
            } else if (hdr.version < 25 && libIl2CppFile != null && soResolver == null) {
                result.put(
                    "info",
                    "Metadata v${hdr.version} decoded cleanly; per-assembly CodeGenModule .so offset resolution was introduced in Unity 2019.1 (v24.2+)."
                )
            }
            return result
        }
    }

    private fun parseImages(
        raf: RandomAccessFile,
        fileLen: Long,
        hdr: MetadataHeader,
        widths: VarWidths,
        strTable: ByteArray
    ): List<ImageInfo> {
        if (hdr.imagesOffset <= 0 || hdr.imagesSize <= 0 || hdr.imagesOffset.toLong() + hdr.imagesSize > fileLen) {
            return emptyList()
        }
        val buf = ByteArray(hdr.imagesSize.coerceAtMost(4 * 1024 * 1024))
        raf.seek(hdr.imagesOffset.toLong())
        raf.readFully(buf)
        val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)

        val stride = when {
            hdr.version >= 38 && hdr.imagesCount > 0 -> buf.size / hdr.imagesCount
            hdr.version >= 25 -> 40
            hdr.version == 24 -> {
                val valid40 = buf.size % 40 == 0 && (0 until minOf(4, buf.size / 40)).any {
                    readStringAt(strTable, bb.getInt(it * 40)).endsWith(".dll", ignoreCase = true)
                }
                if (valid40) 40 else 32
            }
            hdr.version >= 19 -> 24
            else -> 20
        }
        if (stride < 12 + widths.typeDef) return emptyList()

        val count = if (hdr.version >= 38 && hdr.imagesCount > 0) hdr.imagesCount else buf.size / stride
        val out = ArrayList<ImageInfo>(count)
        for (i in 0 until count) {
            val base = i * stride
            if (base + 12 + widths.typeDef > buf.size) break
            val name = readStringAt(strTable, bb.getInt(base))
            val typeStart = readVarIndex(bb, base + 8, widths.typeDef)
            val typeCount = bb.getInt(base + 8 + widths.typeDef)
            if (name.isNotEmpty() && typeStart >= 0 && typeCount >= 0) {
                out += ImageInfo(name, typeStart, typeCount)
            }
        }
        return out
    }

    private fun findImageForType(images: List<ImageInfo>, typeIdx: Int): ImageInfo? =
        images.firstOrNull { typeIdx >= it.typeStart && typeIdx < it.typeStart + it.typeCount }

    private class Arm64CodeGenResolver(
        private val soFile: File,
        private val elfInfo: ElfPatcher.ElfInfo,
        private val relocMap: HashMap<Long, Long>,
        private val modules: Map<String, ModulePointers>
    ) {
        fun moduleCount(): Int = modules.size

        private fun vaToOffsetMem(vaddr: Long): Long? {
            for (l in elfInfo.loads) {
                if (vaddr >= l.vaddr && vaddr < l.vaddr + l.filesz) {
                    return l.offset + (vaddr - l.vaddr)
                }
            }
            return null
        }

        fun resolveMethod(imageName: String, ridIdx: Int): Pair<Long, Long>? {
            val mod = modules[imageName] ?: return null
            if (ridIdx < 0 || ridIdx >= mod.methodCount) return null
            val slotVaddr = mod.pointersVaddr + ridIdx.toLong() * 8L
            val ptrVa = readRelocatedPtr(slotVaddr) ?: return null
            if (ptrVa == 0L) return null
            val fOff = vaToOffsetMem(ptrVa) ?: return null
            return ptrVa to fOff
        }

        private fun readRelocatedPtr(vaddr: Long): Long? {
            relocMap[vaddr]?.let { return it }
            val off = vaToOffsetMem(vaddr) ?: return null
            if (off < 0 || off + 8 > soFile.length()) return null
            RandomAccessFile(soFile, "r").use { raf ->
                raf.seek(off)
                val b = ByteArray(8)
                raf.readFully(b)
                return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).long
            }
        }
    }

    private fun buildArm64CodeGenResolver(soFile: File, imageNames: List<String>): Arm64CodeGenResolver? {
        val info = ElfPatcher.inspectElf(soFile) ?: return null
        if (!info.is64 || info.abi != "arm64-v8a") return null

        val execLoads = info.loads.filter { (it.flags and 1L) != 0L }
        if (execLoads.isEmpty()) return null
        fun isExecVa(va: Long): Boolean = execLoads.any { va >= it.vaddr && va < it.vaddr + it.memsz }

        // 1. Parse .rela.dyn (R_AARCH64_RELATIVE) so relocated pointers inside .data.rel.ro resolve accurately
        val relocMap = HashMap<Long, Long>(65536)
        RandomAccessFile(soFile, "r").use { raf ->
            for (sec in info.sections.filter { it.type == SHT_RELA && it.size > 0 && it.size <= 64 * 1024 * 1024 }) {
                val buf = ByteArray(sec.size.toInt())
                raf.seek(sec.offset); raf.readFully(buf)
                val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
                val count = buf.size / 24
                for (i in 0 until count) {
                    val base = i * 24
                    val rOff = bb.getLong(base)
                    val rInfo = bb.getLong(base + 8)
                    val rAddend = bb.getLong(base + 16)
                    if ((rInfo and 0xFFFFFFFFL) == R_AARCH64_RELATIVE) {
                        relocMap[rOff] = rAddend
                    }
                }
            }
        }

        // 2. Find ASCII C-strings of Unity image names inside .rodata
        val rodata = info.sections.firstOrNull { it.name == ".rodata" && it.size in 1..(64 * 1024 * 1024) } ?: return null
        val roBytes = ByteArray(rodata.size.toInt())
        RandomAccessFile(soFile, "r").use { raf ->
            raf.seek(rodata.offset); raf.readFully(roBytes)
        }
        val strVaToName = HashMap<Long, String>()
        val targetImgs = imageNames.filter { it.endsWith(".dll", ignoreCase = true) }.toSet()
        var pos = 0
        while (pos < roBytes.size) {
            if (roBytes[pos].toInt() == 0) { pos++; continue }
            var end = pos
            while (end < roBytes.size && roBytes[end].toInt() != 0 && end - pos < 128) end++
            if (end < roBytes.size && roBytes[end].toInt() == 0) {
                val len = end - pos
                if (len in 5..120) {
                    val s = String(roBytes, pos, len, Charsets.US_ASCII)
                    if (s in targetImgs) {
                        strVaToName[rodata.addr + pos] = s
                    }
                }
            }
            pos = end + 1
        }
        if (strVaToName.isEmpty()) return null

        // 3. Scan RW data sections (.data.rel.ro*, .data) for Il2CppCodeGenModule structs:
        //    +0x00 moduleName*, +0x08 methodPointerCount (u32), +0x10 methodPointers*
        val dataSecs = info.sections.filter {
            (it.name == ".data.rel.ro" || it.name == ".data.rel.ro.local" || it.name == ".data") &&
                it.size in 24..(48 * 1024 * 1024)
        }
        val modules = HashMap<String, ModulePointers>()
        RandomAccessFile(soFile, "r").use { raf ->
            fun readPtrAtVa(va: Long, secBuf: ByteArray, secAddr: Long): Long {
                relocMap[va]?.let { return it }
                val rel = (va - secAddr).toInt()
                if (rel in 0..(secBuf.size - 8)) {
                    return ByteBuffer.wrap(secBuf, rel, 8).order(ByteOrder.LITTLE_ENDIAN).long
                }
                val fOff = ElfPatcher.vaddrToFileOffset(soFile, va) ?: return 0L
                if (fOff < 0 || fOff + 8 > raf.length()) return 0L
                raf.seek(fOff)
                val b = ByteArray(8); raf.readFully(b)
                return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).long
            }

            for (sec in dataSecs) {
                val buf = ByteArray(sec.size.toInt())
                raf.seek(sec.offset); raf.readFully(buf)
                val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
                var off = 0
                while (off + 24 <= buf.size) {
                    val va = sec.addr + off
                    val namePtr = relocMap[va] ?: bb.getLong(off)
                    val imgName = strVaToName[namePtr]
                    if (imgName != null && imgName !in modules) {
                        val mCount = bb.getInt(off + 8)
                        val mPtrsVa = relocMap[va + 16] ?: bb.getLong(off + 16)
                        if (mCount in 1..500_000 && mPtrsVa > 0) {
                            // Verify at least one of the first 64 method pointers lands inside executable PT_LOAD
                            var validExecPtrs = 0
                            for (k in 0 until minOf(64, mCount)) {
                                val p = readPtrAtVa(mPtrsVa + k * 8L, buf, sec.addr)
                                if (p != 0L && isExecVa(p)) { validExecPtrs++; break }
                            }
                            if (validExecPtrs > 0) {
                                modules[imgName] = ModulePointers(imgName, mCount, mPtrsVa)
                            }
                        }
                    }
                    off += 8
                }
            }
        }
        return if (modules.isNotEmpty()) Arm64CodeGenResolver(soFile, info, relocMap, modules) else null
    }
}
