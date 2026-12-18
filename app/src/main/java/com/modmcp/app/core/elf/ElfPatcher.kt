package com.modmcp.app.core.elf

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Pure-Kotlin ELF64/ELF32 inspector & binary patcher:
 * - Detect ABI & parse program headers / dynamic table / sections / DT_NEEDED
 * - Add DT_NEEDED (in-place slack or 16KB-aligned EOF PT_LOAD relocation)
 * - Allocate new 16KB-aligned R+X PT_LOAD code caves for ARM64/ARM shellcode hooks
 * - Translate between virtual addresses (vaddr) and ELF file offsets
 */
object ElfPatcher {

    private const val PT_NULL = 0L
    private const val PT_LOAD = 1L
    private const val PT_DYNAMIC = 2L
    private const val PT_NOTE = 4L
    private const val PT_GNU_STACK = 0x6474E551L

    private const val PF_X = 1L
    private const val PF_W = 2L
    private const val PF_R = 4L
    private const val PAGE_ALIGN = 0x4000L

    private const val SHT_STRTAB = 3L
    private const val SHT_DYNAMIC = 6L
    private const val SHT_DYNSYM = 11L
    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_STRTAB = 5L
    private const val DT_STRSZ = 10L
    private const val DT_DEBUG = 21L

    data class PhdrInfo(
        val index: Int,
        val type: Long,
        val flags: Long,
        val offset: Long,
        val vaddr: Long,
        val filesz: Long,
        val memsz: Long,
        val align: Long
    )

    data class SectionInfo(
        val index: Int,
        val name: String,
        val type: Long,
        val addr: Long,
        val offset: Long,
        val size: Long
    )

    data class ElfInfo(
        val abi: String?,
        val is64: Boolean,
        val fileSize: Long,
        val neededLibs: List<String>,
        val loads: List<PhdrInfo>,
        val sections: List<SectionInfo>
    )

    data class CodeCave(
        val fileOffset: Long,
        val vaddr: Long,
        val size: Long
    )

    private data class Phdr(
        val index: Int,
        val headerOffset: Long,
        val type: Long,
        val flags: Long,
        val offset: Long,
        val vaddr: Long,
        val paddr: Long,
        val filesz: Long,
        val memsz: Long,
        val align: Long
    )

    private data class Shdr(
        val index: Int,
        val headerOffset: Long,
        val nameOff: Int,
        val type: Long,
        val addr: Long,
        val offset: Long,
        val size: Long,
        val link: Int
    )

    private data class DynEntry(val offset: Long, val tag: Long, val value: Long)

    private data class ElfLayout(
        val is64: Boolean,
        val dynEntrySize: Int,
        val ePhnumOffset: Long,
        val ePhnum: Int,
        val ePhentsize: Int,
        val ePhoff: Long,
        val eShstrndx: Int,
        val phdrs: List<Phdr>,
        val loads: List<Phdr>,
        val ptDynamic: Phdr?,
        val sections: List<Shdr>,
        val dynEntries: List<DynEntry>,
        val strtabFileOff: Long,
        val strtabVaddr: Long,
        val strtabSize: Long
    )

    private class Reader(val raf: RandomAccessFile) {
        fun u16(off: Long): Int {
            raf.seek(off); val b = ByteArray(2); raf.readFully(b)
            return (b[0].toInt() and 0xFF) or ((b[1].toInt() and 0xFF) shl 8)
        }

        fun u32(off: Long): Long {
            raf.seek(off); val b = ByteArray(4); raf.readFully(b)
            var v = 0L
            for (i in 0..3) v = v or ((b[i].toLong() and 0xFF) shl (8 * i))
            return v
        }

        fun i32(off: Long): Long = u32(off).toInt().toLong()

        fun u64(off: Long): Long {
            raf.seek(off); val b = ByteArray(8); raf.readFully(b)
            var v = 0L
            for (i in 0..7) v = v or ((b[i].toLong() and 0xFF) shl (8 * i))
            return v
        }

        fun cstring(off: Long, max: Int = 4096): String {
            if (off < 0 || off >= raf.length()) return ""
            raf.seek(off)
            val sb = StringBuilder()
            var i = 0
            while (i < max) {
                val c = raf.read()
                if (c <= 0) break
                sb.append(c.toChar())
                i++
            }
            return sb.toString()
        }

        fun bytesZero(off: Long, len: Int): Boolean {
            if (len < 0 || off < 0 || off + len > raf.length()) return false
            val buf = ByteArray(minOf(len, 8192))
            var remaining = len
            var pos = off
            while (remaining > 0) {
                val chunk = minOf(remaining, buf.size)
                raf.seek(pos); raf.readFully(buf, 0, chunk)
                for (i in 0 until chunk) if (buf[i].toInt() != 0) return false
                pos += chunk
                remaining -= chunk
            }
            return true
        }
    }

    fun inspectElf(file: File): ElfInfo? {
        val abi = detectAbi(file)
        RandomAccessFile(file, "r").use { raf ->
            val r = Reader(raf)
            val layout = parseElf(r, raf.length()) ?: return null
            val needed = if (layout.strtabFileOff >= 0) {
                layout.dynEntries.filter { it.tag == DT_NEEDED }.map { r.cstring(layout.strtabFileOff + it.value) }
            } else emptyList()

            val shstr = layout.sections.getOrNull(layout.eShstrndx)
                ?.takeIf { it.type == SHT_STRTAB && it.offset > 0 && it.offset + it.size <= raf.length() }

            val secInfos = layout.sections.map { s ->
                val secName = if (shstr != null && s.nameOff >= 0 && s.nameOff < shstr.size) {
                    r.cstring(shstr.offset + s.nameOff, 256)
                } else ""
                SectionInfo(s.index, secName, s.type, s.addr, s.offset, s.size)
            }
            val loadInfos = layout.loads.map {
                PhdrInfo(it.index, it.type, it.flags, it.offset, it.vaddr, it.filesz, it.memsz, it.align)
            }
            return ElfInfo(abi, layout.is64, raf.length(), needed, loadInfos, secInfos)
        }
    }

    fun vaddrToFileOffset(file: File, vaddr: Long): Long? {
        RandomAccessFile(file, "r").use { raf ->
            val layout = parseElf(Reader(raf), raf.length()) ?: return null
            return vaddrToFileOffset(layout.loads, vaddr)
        }
    }

    fun fileOffsetToVaddr(file: File, fileOffset: Long): Long? {
        RandomAccessFile(file, "r").use { raf ->
            val layout = parseElf(Reader(raf), raf.length()) ?: return null
            for (l in layout.loads) {
                if (fileOffset >= l.offset && fileOffset < l.offset + l.filesz) {
                    return l.vaddr + (fileOffset - l.offset)
                }
            }
            return null
        }
    }

    fun getNeeded(file: File): List<String> = inspectElf(file)?.neededLibs.orEmpty()

    fun addNeeded(file: File, needed: String): Boolean {
        require(needed.isNotBlank() && !needed.contains('/')) { "needed must be a plain library filename" }
        RandomAccessFile(file, "rw").use { raf ->
            val r = Reader(raf)
            val layout = parseElf(r, raf.length()) ?: return false
            if (layout.ptDynamic == null || layout.strtabFileOff < 0) return false
            if (layout.dynEntries.any { it.tag == DT_NEEDED && r.cstring(layout.strtabFileOff + it.value) == needed }) {
                return true
            }
            val nameBytes = needed.toByteArray(Charsets.US_ASCII)
            if (tryInPlacePatch(raf, r, layout, nameBytes)) {
                raf.fd.sync()
                return true
            }
            if (tryEofRelocatePatch(raf, r, layout, nameBytes)) {
                raf.fd.sync()
                return true
            }
            return false
        }
    }

    /**
     * Appends a new 16KB-aligned R+X PT_LOAD code cave filled with NOPs (0xD503201F on ARM64)
     * so an LLM or patcher can place executable trampoline code inside the .so cleanly.
     */
    fun allocCodeCave(file: File, sizeBytes: Long = 4096L, executable: Boolean = true): CodeCave? {
        val allocSize = alignUp(sizeBytes.coerceAtLeast(256L), PAGE_ALIGN)
        RandomAccessFile(file, "rw").use { raf ->
            val r = Reader(raf)
            val layout = parseElf(r, raf.length()) ?: return null
            val slot = findSparePhdrSlot(r, layout) ?: return null

            val origLen = raf.length()
            val newSegFileOff = alignUp(origLen, PAGE_ALIGN)
            val maxVaddrEnd = layout.loads.maxOfOrNull { it.vaddr + it.memsz } ?: return null
            val newSegVaddr = alignUp(maxVaddrEnd, PAGE_ALIGN)

            if (newSegFileOff > origLen) {
                writeZeroPad(raf, origLen, (newSegFileOff - origLen).toInt())
            }
            if (executable && detectAbi(file) == "arm64-v8a") {
                writeArm64Nops(raf, newSegFileOff, allocSize.toInt())
            } else {
                writeZeroPad(raf, newSegFileOff, allocSize.toInt())
            }

            val flags = if (executable) (PF_R or PF_X) else (PF_R or PF_W)
            writePhdr(
                raf, layout.is64, slot.first, PT_LOAD, flags,
                newSegFileOff, newSegVaddr, newSegVaddr, allocSize, allocSize, PAGE_ALIGN
            )
            if (slot.second) {
                raf.seek(layout.ePhnumOffset)
                writeU16(raf, layout.ePhnum + 1)
            }
            raf.fd.sync()
            return CodeCave(newSegFileOff, newSegVaddr, allocSize)
        }
    }

    private fun findSparePhdrSlot(r: Reader, layout: ElfLayout): Pair<Long, Boolean>? {
        val nullPhdr = layout.phdrs.firstOrNull { it.type == PT_NULL }
        if (nullPhdr != null) return nullPhdr.headerOffset to false

        val notePhdr = layout.phdrs.firstOrNull { it.type == PT_NOTE }
        if (notePhdr != null) return notePhdr.headerOffset to false

        val endOfPhdrs = layout.ePhoff + layout.ePhnum.toLong() * layout.ePhentsize
        val overlapsSection = layout.sections.any { it.offset > 0 && it.offset < endOfPhdrs + layout.ePhentsize }
        if (!overlapsSection && r.bytesZero(endOfPhdrs, layout.ePhentsize)) {
            return endOfPhdrs to true
        }

        val nonExecStackPhdr = layout.phdrs.firstOrNull { it.type == PT_GNU_STACK && (it.flags and PF_X) == 0L }
        if (nonExecStackPhdr != null) return nonExecStackPhdr.headerOffset to false
        return null
    }

    private fun tryInPlacePatch(raf: RandomAccessFile, r: Reader, layout: ElfLayout, nameBytes: ByteArray): Boolean {
        val ptDyn = layout.ptDynamic ?: return false
        val neededLen = nameBytes.size + 1
        val dynEnd = layout.strtabFileOff + layout.strtabSize
        val candidates = mutableListOf<Pair<Long, Long>>()
        layout.sections.filter { it.offset >= dynEnd && it.size > 0 }
            .minByOrNull { it.offset }?.let { candidates += dynEnd to it.offset }
        for (load in layout.loads) {
            if (dynEnd in load.offset..(load.offset + load.filesz)) candidates += dynEnd to (load.offset + load.filesz)
        }

        var strFilePos = -1L
        var strTabOffset = -1L
        for ((start, end) in candidates) {
            if (end - start < neededLen) continue
            val inLoad = layout.loads.any { start >= it.offset && start + neededLen <= it.offset + it.filesz }
            if (inLoad && r.bytesZero(start, neededLen)) {
                strFilePos = start; strTabOffset = start - layout.strtabFileOff; break
            }
        }
        if (strFilePos < 0) return false

        val sectionEnd = ptDyn.offset + ptDyn.filesz
        var slotOffset = -1L
        var needTerminatorAfter = false
        val debugEntry = layout.dynEntries.firstOrNull { it.tag == DT_DEBUG }
        if (debugEntry != null) {
            slotOffset = debugEntry.offset
        } else {
            val nullEntry = layout.dynEntries.firstOrNull { it.tag == DT_NULL } ?: return false
            val spareEntries = ((sectionEnd - (nullEntry.offset + layout.dynEntrySize)) / layout.dynEntrySize).toInt()
            if (spareEntries < 1) return false
            slotOffset = nullEntry.offset
            needTerminatorAfter = true
        }

        raf.seek(strFilePos); raf.write(nameBytes); raf.write(0)
        val newStrEnd = strTabOffset + neededLen
        val strszEntry = layout.dynEntries.firstOrNull { it.tag == DT_STRSZ }
        if (strszEntry != null && newStrEnd > strszEntry.value) {
            raf.seek(strszEntry.offset + (layout.dynEntrySize / 2))
            writeWord(raf, layout.is64, newStrEnd)
        }
        raf.seek(slotOffset)
        writeWord(raf, layout.is64, DT_NEEDED)
        writeWord(raf, layout.is64, strTabOffset)
        if (needTerminatorAfter) {
            raf.seek(slotOffset + layout.dynEntrySize)
            writeWord(raf, layout.is64, DT_NULL)
            writeWord(raf, layout.is64, 0L)
        }
        return true
    }

    private fun tryEofRelocatePatch(raf: RandomAccessFile, r: Reader, layout: ElfLayout, nameBytes: ByteArray): Boolean {
        val ptDyn = layout.ptDynamic ?: return false
        val slot = findSparePhdrSlot(r, layout) ?: return false
        val origLen = raf.length()
        if (layout.strtabFileOff < 0 || layout.strtabSize <= 0 || layout.strtabFileOff + layout.strtabSize > origLen) return false

        val oldDynstr = ByteArray(layout.strtabSize.toInt())
        raf.seek(layout.strtabFileOff); raf.readFully(oldDynstr)

        val newNeededStrOff = oldDynstr.size.toLong()
        val newDynstrSize = oldDynstr.size.toLong() + nameBytes.size + 1L
        val newSegFileOff = alignUp(origLen, PAGE_ALIGN)
        val maxVaddrEnd = layout.loads.maxOf { it.vaddr + it.memsz }
        val newSegVaddr = alignUp(maxVaddrEnd, PAGE_ALIGN)

        val rebuiltEntries = mutableListOf<Pair<Long, Long>>()
        var insertedNeeded = false
        for (e in layout.dynEntries) {
            if (e.tag == DT_NULL) break
            if (!insertedNeeded && e.tag == DT_NEEDED) {
                rebuiltEntries += DT_NEEDED to newNeededStrOff
                insertedNeeded = true
            }
            rebuiltEntries += e.tag to when (e.tag) {
                DT_STRTAB -> newSegVaddr
                DT_STRSZ -> newDynstrSize
                else -> e.value
            }
        }
        if (!insertedNeeded) rebuiltEntries.add(0, DT_NEEDED to newNeededStrOff)
        rebuiltEntries += DT_NULL to 0L

        val dynRelOff = alignUp(newDynstrSize, 16L)
        val newDynFileOff = newSegFileOff + dynRelOff
        val newDynVaddr = newSegVaddr + dynRelOff
        val newDynSize = rebuiltEntries.size.toLong() * layout.dynEntrySize
        val newSegSize = dynRelOff + newDynSize

        if (newSegFileOff > origLen) writeZeroPad(raf, origLen, (newSegFileOff - origLen).toInt())
        raf.seek(newSegFileOff); raf.write(oldDynstr); raf.write(nameBytes); raf.write(0)
        val gapToDyn = (newDynFileOff - (newSegFileOff + newDynstrSize)).toInt()
        if (gapToDyn > 0) writeZeroPad(raf, newSegFileOff + newDynstrSize, gapToDyn)
        raf.seek(newDynFileOff)
        for ((tag, value) in rebuiltEntries) {
            writeWord(raf, layout.is64, tag)
            writeWord(raf, layout.is64, value)
        }

        writePhdr(raf, layout.is64, ptDyn.headerOffset, PT_DYNAMIC, ptDyn.flags, newDynFileOff, newDynVaddr, newDynVaddr, newDynSize, newDynSize, ptDyn.align)
        writePhdr(raf, layout.is64, slot.first, PT_LOAD, PF_R or PF_W, newSegFileOff, newSegVaddr, newSegVaddr, newSegSize, newSegSize, PAGE_ALIGN)
        if (slot.second) {
            raf.seek(layout.ePhnumOffset); writeU16(raf, layout.ePhnum + 1)
        }
        val dynShdr = layout.sections.firstOrNull { it.type == SHT_DYNAMIC }
        if (dynShdr != null) {
            writeShdrLocation(raf, layout.is64, dynShdr.headerOffset, newDynVaddr, newDynFileOff, newDynSize)
            layout.sections.getOrNull(dynShdr.link)?.let {
                writeShdrLocation(raf, layout.is64, it.headerOffset, newSegVaddr, newSegFileOff, newDynstrSize)
            }
        }
        return true
    }

    private fun writeArm64Nops(raf: RandomAccessFile, offset: Long, count: Int) {
        raf.seek(offset)
        val chunk = ByteArray(minOf(count, 8192))
        var i = 0
        while (i + 3 < chunk.size) {
            chunk[i] = 0x1F; chunk[i + 1] = 0x20; chunk[i + 2] = 0x03; chunk[i + 3] = 0xD5.toByte()
            i += 4
        }
        var rem = count
        while (rem > 0) {
            val w = minOf(rem, chunk.size)
            raf.write(chunk, 0, w)
            rem -= w
        }
    }

    private fun writeZeroPad(raf: RandomAccessFile, offset: Long, count: Int) {
        if (count <= 0) return
        raf.seek(offset)
        val zeros = ByteArray(minOf(count, 8192))
        var rem = count
        while (rem > 0) {
            val chunk = minOf(rem, zeros.size)
            raf.write(zeros, 0, chunk)
            rem -= chunk
        }
    }

    private fun writeU16(raf: RandomAccessFile, value: Int) {
        raf.write(value and 0xFF); raf.write((value ushr 8) and 0xFF)
    }

    private fun writeU32(raf: RandomAccessFile, value: Long) {
        for (i in 0..3) raf.write((value ushr (8 * i)).toInt() and 0xFF)
    }

    private fun writeWord(raf: RandomAccessFile, is64: Boolean, value: Long) {
        val count = if (is64) 8 else 4
        for (i in 0 until count) raf.write((value ushr (8 * i)).toInt() and 0xFF)
    }

    private fun writePhdr(
        raf: RandomAccessFile, is64: Boolean, headerOffset: Long, type: Long, flags: Long,
        offset: Long, vaddr: Long, paddr: Long, filesz: Long, memsz: Long, align: Long
    ) {
        raf.seek(headerOffset)
        if (is64) {
            writeU32(raf, type); writeU32(raf, flags)
            writeWord(raf, true, offset); writeWord(raf, true, vaddr); writeWord(raf, true, paddr)
            writeWord(raf, true, filesz); writeWord(raf, true, memsz); writeWord(raf, true, align)
        } else {
            writeU32(raf, type); writeWord(raf, false, offset); writeWord(raf, false, vaddr)
            writeWord(raf, false, paddr); writeWord(raf, false, filesz); writeWord(raf, false, memsz)
            writeU32(raf, flags); writeWord(raf, false, align)
        }
    }

    private fun writeShdrLocation(raf: RandomAccessFile, is64: Boolean, headerOffset: Long, addr: Long, offset: Long, size: Long) {
        raf.seek(headerOffset + if (is64) 16 else 12)
        writeWord(raf, is64, addr); writeWord(raf, is64, offset); writeWord(raf, is64, size)
    }

    private fun alignUp(value: Long, align: Long): Long {
        val rem = value % align
        return if (rem == 0L) value else value + (align - rem)
    }

    private fun vaddrToFileOffset(loads: List<Phdr>, vaddr: Long): Long? {
        for (l in loads) {
            if (vaddr >= l.vaddr && vaddr < l.vaddr + l.filesz) return l.offset + (vaddr - l.vaddr)
        }
        return null
    }

    private fun parseElf(r: Reader, fileLen: Long): ElfLayout? {
        if (fileLen < 52) return null
        val ident = ByteArray(16)
        r.raf.seek(0); r.raf.readFully(ident)
        if (ident[0] != 0x7F.toByte() || ident[1] != 'E'.code.toByte() ||
            ident[2] != 'L'.code.toByte() || ident[3] != 'F'.code.toByte()
        ) return null

        val is64 = when (ident[4].toInt()) { 2 -> true; 1 -> false; else -> return null }
        if (ident[5].toInt() != 1 || (is64 && fileLen < 64)) return null

        val ePhoff = if (is64) r.u64(32) else r.u32(28)
        val eShoff = if (is64) r.u64(40) else r.u32(32)
        val ePhentsize = if (is64) r.u16(54) else r.u16(42)
        val ePhnumOffset = if (is64) 56L else 44L
        val ePhnum = r.u16(ePhnumOffset)
        val eShentsize = if (is64) r.u16(58) else r.u16(46)
        val eShnum = if (is64) r.u16(60) else r.u16(48)
        val eShstrndx = if (is64) r.u16(62) else r.u16(50)
        if (ePhoff == 0L || ePhnum == 0) return null

        val phdrs = mutableListOf<Phdr>()
        for (i in 0 until ePhnum) {
            val off = ePhoff + i * ePhentsize.toLong()
            if (off + ePhentsize > fileLen) break
            phdrs += if (is64) {
                Phdr(i, off, r.u32(off), r.u32(off + 4), r.u64(off + 8), r.u64(off + 16), r.u64(off + 24), r.u64(off + 32), r.u64(off + 40), r.u64(off + 48))
            } else {
                Phdr(i, off, r.u32(off), r.u32(off + 24), r.u32(off + 4), r.u32(off + 8), r.u32(off + 12), r.u32(off + 16), r.u32(off + 20), r.u32(off + 28))
            }
        }
        val loads = phdrs.filter { it.type == PT_LOAD }
        val ptDynamic = phdrs.firstOrNull { it.type == PT_DYNAMIC && it.filesz > 0 }

        val sections = mutableListOf<Shdr>()
        if (eShoff > 0 && eShnum > 0 && eShentsize > 0) {
            for (i in 0 until eShnum) {
                val off = eShoff + i * eShentsize.toLong()
                if (off + eShentsize > fileLen) break
                sections += Shdr(
                    i, off, r.u32(off).toInt(), r.u32(off + 4),
                    if (is64) r.u64(off + 16) else r.u32(off + 12),
                    if (is64) r.u64(off + 24) else r.u32(off + 16),
                    if (is64) r.u64(off + 32) else r.u32(off + 20),
                    r.u32(if (is64) off + 40 else off + 24).toInt()
                )
            }
        }

        val entrySize = if (is64) 16 else 8
        val dynEntries = mutableListOf<DynEntry>()
        if (ptDynamic != null) {
            val count = (ptDynamic.filesz / entrySize).toInt()
            for (i in 0 until count) {
                val off = ptDynamic.offset + i * entrySize.toLong()
                if (off + entrySize > fileLen) break
                val tag = if (is64) r.u64(off) else r.i32(off)
                val value = if (is64) r.u64(off + 8) else r.u32(off + 4)
                dynEntries += DynEntry(off, tag, value)
                if (tag == DT_NULL) break
            }
        }

        val strtabVaddr = dynEntries.firstOrNull { it.tag == DT_STRTAB }?.value ?: -1L
        val dynShdr = sections.firstOrNull { it.type == SHT_DYNAMIC }
        val strShdr = dynShdr?.let { sections.getOrNull(it.link) }
        val strtabFileOff = if (strtabVaddr >= 0) (vaddrToFileOffset(loads, strtabVaddr) ?: strShdr?.offset ?: -1L) else (strShdr?.offset ?: -1L)
        val strtabSize = dynEntries.firstOrNull { it.tag == DT_STRSZ }?.value ?: strShdr?.size ?: 0L

        return ElfLayout(is64, entrySize, ePhnumOffset, ePhnum, ePhentsize, ePhoff, eShstrndx, phdrs, loads, ptDynamic, sections, dynEntries, strtabFileOff, strtabVaddr, strtabSize)
    }

    fun detectAbi(file: File): String? {
        if (!file.exists() || file.length() < 20L) return null
        return runCatching {
            val hdr = ByteArray(20)
            RandomAccessFile(file, "r").use { it.readFully(hdr) }
            if (hdr[0] != 0x7F.toByte() || hdr[1] != 'E'.code.toByte() ||
                hdr[2] != 'L'.code.toByte() || hdr[3] != 'F'.code.toByte()
            ) return@runCatching null
            val elfClass = hdr[4].toInt() and 0xFF
            val elfData = hdr[5].toInt() and 0xFF
            if (elfData != 1) return@runCatching null
            val machine = (hdr[18].toInt() and 0xFF) or ((hdr[19].toInt() and 0xFF) shl 8)
            when {
                elfClass == 2 && machine == 183 -> "arm64-v8a"
                elfClass == 1 && machine == 40 -> "armeabi-v7a"
                elfClass == 2 && machine == 62 -> "x86_64"
                elfClass == 1 && machine == 3 -> "x86"
                else -> null
            }
        }.getOrNull()
    }

    fun extractSymbolsAndStrings(file: File, query: String? = null, limit: Int = 150): JSONObject {
        val q = query?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
        val maxHits = limit.coerceIn(1, 500)
        val exports = JSONArray()
        val imports = JSONArray()
        val jniMethods = JSONArray()
        val strings = JSONArray()

        RandomAccessFile(file, "r").use { raf ->
            val r = Reader(raf)
            val fileLen = raf.length()
            val layout = parseElf(r, fileLen) ?: throw IllegalStateException("Not a valid ELF binary")
            val shstr = layout.sections.getOrNull(layout.eShstrndx)
                ?.takeIf { it.type == SHT_STRTAB && it.offset > 0 && it.offset + it.size <= fileLen }

            // 1. Parse .dynsym / .dynstr
            val dynsym = layout.sections.firstOrNull { it.type == SHT_DYNSYM && it.size > 0 && it.offset + it.size <= fileLen }
            val dynstr = dynsym?.let { layout.sections.getOrNull(it.link) }
                ?.takeIf { it.size > 0 && it.offset + it.size <= fileLen }
            if (dynsym != null && dynstr != null) {
                val symBytes = ByteArray(dynsym.size.coerceAtMost(32L * 1024L * 1024L).toInt())
                val strBytes = ByteArray(dynstr.size.coerceAtMost(32L * 1024L * 1024L).toInt())
                raf.seek(dynsym.offset); raf.readFully(symBytes)
                raf.seek(dynstr.offset); raf.readFully(strBytes)
                val bb = ByteBuffer.wrap(symBytes).order(ByteOrder.LITTLE_ENDIAN)
                val stride = if (layout.is64) 24 else 16
                val count = symBytes.size / stride
                for (i in 0 until count) {
                    val base = i * stride
                    val nameOff = bb.getInt(base)
                    val symVal = if (layout.is64) bb.getLong(base + 8) else (bb.getInt(base + 4).toLong() and 0xFFFFFFFFL)
                    val symSize = if (layout.is64) bb.getLong(base + 16) else (bb.getInt(base + 8).toLong() and 0xFFFFFFFFL)
                    val shndx = if (layout.is64) (bb.getShort(base + 6).toInt() and 0xFFFF) else (bb.getShort(base + 14).toInt() and 0xFFFF)
                    if (nameOff <= 0 || nameOff >= strBytes.size) continue
                    var end = nameOff
                    while (end < strBytes.size && strBytes[end].toInt() != 0) end++
                    val name = String(strBytes, nameOff, end - nameOff, Charsets.UTF_8)
                    if (name.isEmpty()) continue
                    if (q != null && !name.lowercase().contains(q)) continue

                    val isJni = name.startsWith("Java_") || name == "JNI_OnLoad"
                    if (shndx == 0) {
                        if (imports.length() < maxHits) imports.put(name)
                    } else {
                        val fOff = vaddrToFileOffset(layout.loads, symVal)
                        val obj = JSONObject()
                            .put("name", name)
                            .put("vaddrHex", "0x" + java.lang.Long.toHexString(symVal))
                            .put("fileOffsetHex", fOff?.let { "0x" + java.lang.Long.toHexString(it) } ?: JSONObject.NULL)
                            .put("size", symSize)
                        if (isJni && jniMethods.length() < maxHits) jniMethods.put(obj)
                        if (exports.length() < maxHits) exports.put(obj)
                    }
                }
            }

            // 2. Scan .rodata (and .data) for printable ASCII strings
            val strSecs = layout.sections.filter { s ->
                val n = if (shstr != null && s.nameOff >= 0 && s.nameOff < shstr.size) r.cstring(shstr.offset + s.nameOff, 128) else ""
                (n == ".rodata" || n == ".rodata.str1.1") && s.size in 1..(24L * 1024L * 1024L) && s.offset + s.size <= fileLen
            }
            for (sec in strSecs) {
                if (strings.length() >= maxHits) break
                val buf = ByteArray(sec.size.toInt())
                raf.seek(sec.offset); raf.readFully(buf)
                var pos = 0
                while (pos < buf.size && strings.length() < maxHits) {
                    val b = buf[pos].toInt() and 0xFF
                    if (b !in 32..126) { pos++; continue }
                    var end = pos
                    while (end < buf.size && (buf[end].toInt() and 0xFF) in 32..126 && end - pos < 512) end++
                    if (end < buf.size && buf[end].toInt() == 0 && end - pos >= 4) {
                        val s = String(buf, pos, end - pos, Charsets.US_ASCII)
                        if (q == null || s.lowercase().contains(q)) {
                            strings.put(
                                JSONObject()
                                    .put("value", s)
                                    .put("vaddrHex", "0x" + java.lang.Long.toHexString(sec.addr + pos))
                                    .put("fileOffsetHex", "0x" + java.lang.Long.toHexString(sec.offset + pos))
                            )
                        }
                    }
                    pos = end + 1
                }
            }
        }

        return JSONObject()
            .put("jniMethods", jniMethods)
            .put("exports", exports)
            .put("imports", imports)
            .put("strings", strings)
    }
}
