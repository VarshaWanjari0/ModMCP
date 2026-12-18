package com.modmcp.app.core.dex

import com.android.tools.smali.baksmali.Baksmali
import com.android.tools.smali.baksmali.BaksmaliOptions
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction21c
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction31c
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21s
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction31i
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction51l
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.rewriter.DexRewriter
import com.android.tools.smali.dexlib2.rewriter.MethodRewriter
import com.android.tools.smali.dexlib2.rewriter.Rewriter
import com.android.tools.smali.dexlib2.rewriter.RewriterModule
import com.android.tools.smali.dexlib2.rewriter.Rewriters
import com.android.tools.smali.dexlib2.writer.io.FileDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.android.tools.smali.smali.Smali
import com.android.tools.smali.smali.SmaliOptions
import com.modmcp.app.core.perf.PerfConfig
import com.modmcp.app.core.session.ModSessionManager.Session
import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.api.impl.NoOpCodeCache
import jadx.api.impl.SimpleCodeWriter
import jadx.api.security.JadxSecurityFlag
import jadx.api.security.impl.JadxSecurity
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.function.Function

/**
 * High-speed DEX / Smali / JADX engine powered by smali-dexlib2 3.0.10 + JADX 1.5.1.
 */
object DexSmaliEngine {

    private data class CachedDex(val stamp: Long, val byteLen: Int, val dex: DexFile)
    private val dexCache = ConcurrentHashMap<String, CachedDex>()
    private val URL_REGEX = Regex("""https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+""")

    private fun opcodes(): Opcodes = Opcodes.forApi(33)

    fun listDexNames(session: Session): List<String> =
        session.listAllEntryNames()
            .filter { it.matches(Regex("^classes\\d*\\.dex$")) }
            .sortedWith(compareBy<String> {
                if (it == "classes.dex") 1 else it.removePrefix("classes").removeSuffix(".dex").toIntOrNull() ?: 999
            })

    private fun loadDexWithSize(session: Session, dexName: String): Pair<DexFile, Int> {
        val stamp = session.entryStamp(dexName)
        val key = "${session.id}::$dexName"
        dexCache[key]?.let { c ->
            if (c.stamp == stamp) return c.dex to c.byteLen
        }
        val bytes = session.readEffectiveBytes(dexName)
        val parsed: DexFile = runCatching { DexBackedDexFile(opcodes(), bytes) }.getOrElse {
            val f = File(session.workDir, "_tmp_read_$dexName").apply {
                parentFile?.mkdirs(); writeBytes(bytes)
            }
            try { DexFileFactory.loadDexFile(f, opcodes()) } finally { f.delete() }
        }
        if (dexCache.size > 16) dexCache.clear()
        dexCache[key] = CachedDex(stamp, bytes.size, parsed)
        return parsed to bytes.size
    }

    private fun loadDex(session: Session, dexName: String): DexFile = loadDexWithSize(session, dexName).first

    fun listDexFiles(session: Session): JSONArray {
        val names = listDexNames(session)
        val rows = PerfConfig.mapParallel(names, PerfConfig.ioWorkerCount()) { name ->
            val (dex, sz) = loadDexWithSize(session, name)
            JSONObject()
                .put("name", name)
                .put("sizeBytes", sz)
                .put("classCount", dex.classes.size)
        }
        return JSONArray().apply { rows.forEach { put(it) } }
    }

    fun listClasses(
        session: Session,
        dexName: String? = null,
        filter: String? = null,
        limit: Int = 200,
        offset: Int = 0
    ): JSONObject {
        val dexes = if (!dexName.isNullOrBlank()) listOf(dexName) else listDexNames(session)
        val q = filter?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
        val maxItems = limit.coerceIn(1, 500)
        val skip = offset.coerceAtLeast(0)

        val arr = JSONArray()
        var matched = 0
        for (dn in dexes) {
            val dex = loadDex(session, dn)
            for (cls in dex.classes.sortedBy { it.type }) {
                if (q != null && !cls.type.lowercase().contains(q)) continue
                if (matched >= skip && arr.length() < maxItems) {
                    arr.put(
                        JSONObject()
                            .put("dex", dn)
                            .put("class", cls.type)
                            .put("superclass", cls.superclass ?: "")
                            .put("methodCount", cls.methods.count())
                            .put("fieldCount", cls.fields.count())
                    )
                }
                matched++
            }
        }
        return JSONObject()
            .put("totalMatched", matched)
            .put("offset", skip)
            .put("returned", arr.length())
            .put("classes", arr)
    }

    fun searchDex(
        session: Session,
        query: String,
        scope: String = "all",
        dexName: String? = null,
        limit: Int = 100
    ): JSONObject {
        require(query.isNotBlank()) { "Search query cannot be blank" }
        val dexes = if (!dexName.isNullOrBlank()) listOf(dexName) else listDexNames(session)
        val q = query.lowercase()
        val sc = scope.lowercase().trim()
        val maxHits = limit.coerceIn(1, 500)

        val perDexHits = PerfConfig.mapParallel(dexes, PerfConfig.ioWorkerCount()) { dn ->
            val dexHits = mutableListOf<JSONObject>()
            val dex = loadDex(session, dn)
            for (cls in dex.classes) {
                if (dexHits.size >= maxHits) break
                if ((sc == "all" || sc == "classes") && cls.type.lowercase().contains(q)) {
                    dexHits.add(JSONObject().put("kind", "class").put("dex", dn).put("class", cls.type))
                }
                if (sc == "all" || sc == "fields") {
                    for (f in cls.fields) {
                        if (dexHits.size >= maxHits) break
                        if (f.name.lowercase().contains(q) || f.type.lowercase().contains(q)) {
                            dexHits.add(
                                JSONObject().put("kind", "field").put("dex", dn)
                                    .put("class", cls.type).put("name", f.name).put("type", f.type)
                            )
                        }
                    }
                }
                if (sc == "all" || sc == "methods" || sc == "strings") {
                    for (m in cls.methods) {
                        if (dexHits.size >= maxHits) break
                        if ((sc == "all" || sc == "methods") && m.name.lowercase().contains(q)) {
                            dexHits.add(
                                JSONObject().put("kind", "method").put("dex", dn)
                                    .put("class", cls.type).put("method", "${m.name}(${m.parameterTypes.joinToString("")})${m.returnType}")
                            )
                        }
                        if (sc == "all" || sc == "strings") {
                            val impl = m.implementation ?: continue
                            for (insn in impl.instructions) {
                                if (dexHits.size >= maxHits) break
                                val str = when (insn) {
                                    is Instruction21c -> (insn.reference as? StringReference)?.string
                                    is Instruction31c -> (insn.reference as? StringReference)?.string
                                    else -> null
                                }
                                if (str != null && str.lowercase().contains(q)) {
                                    dexHits.add(
                                        JSONObject().put("kind", "string").put("dex", dn)
                                            .put("class", cls.type).put("method", m.name)
                                            .put("string", if (str.length > 300) str.take(300) + "..." else str)
                                    )
                                }
                            }
                        }
                    }
                }
            }
            dexHits
        }
        val hits = JSONArray()
        for (list in perDexHits) {
            for (h in list) {
                if (hits.length() >= maxHits) break
                hits.put(h)
            }
        }
        return JSONObject().put("query", query).put("scope", sc).put("hits", hits)
    }

    fun normalizeClassDesc(name: String): String {
        val t = name.trim()
        return if (t.startsWith("L") && t.endsWith(";")) t else "L${t.replace('.', '/')};"
    }

    fun decompileClass(session: Session, className: String, dexName: String? = null): JSONObject {
        val targetType = normalizeClassDesc(className)
        val dexes = if (!dexName.isNullOrBlank()) listOf(dexName) else listDexNames(session)
        var foundDex: String? = null
        var foundClass: ClassDef? = null
        var usedOpcodes = opcodes()

        for (dn in dexes) {
            val dex = loadDex(session, dn)
            val cls = dex.classes.firstOrNull { it.type == targetType }
            if (cls != null) {
                foundDex = dn
                foundClass = cls
                usedOpcodes = dex.opcodes
                break
            }
        }
        require(foundClass != null && foundDex != null) { "Class not found: $targetType" }

        val tmpOut = File(session.workDir, "baksmali_${System.currentTimeMillis()}").apply { mkdirs() }
        try {
            val opts = BaksmaliOptions().apply {
                apiLevel = 33
                localsDirective = true
                parameterRegisters = true
            }
            val singleDex = ImmutableDexFile(usedOpcodes, listOf(foundClass))
            val ok = Baksmali.disassembleDexFile(singleDex, tmpOut, 1, opts)
            val smaliFile = tmpOut.walkTopDown().firstOrNull { it.isFile && it.name.endsWith(".smali") }
                ?: throw IllegalStateException("Baksmali failed for $targetType (ok=$ok)")
            return JSONObject()
                .put("dex", foundDex)
                .put("class", targetType)
                .put("smali", smaliFile.readText(Charsets.UTF_8))
        } finally {
            tmpOut.deleteRecursively()
        }
    }

    fun patchSmali(
        session: Session,
        className: String,
        findText: String,
        replaceText: String,
        replaceAll: Boolean = false,
        targetDexName: String? = null
    ): JSONObject {
        require(findText.isNotEmpty()) { "findText cannot be empty" }
        val dec = decompileClass(session, className, targetDexName)
        val smali = dec.getString("smali")
        val dex = targetDexName?.takeIf { it.isNotBlank() } ?: dec.getString("dex")
        var idx = 0
        var count = 0
        while (true) {
            idx = smali.indexOf(findText, idx)
            if (idx < 0) break
            count++
            idx += findText.length
        }
        require(count > 0) { "Target snippet not found in Smali of ${dec.getString("class")}" }
        val updated = if (replaceAll) smali.replace(findText, replaceText) else smali.replaceFirst(findText, replaceText)
        val compiled = compileSmali(session, updated, dex)
        return compiled
            .put("class", dec.getString("class"))
            .put("replacements", if (replaceAll) count else 1)
    }

    fun findXrefs(
        session: Session,
        target: String,
        kind: String = "all",
        dexName: String? = null,
        limit: Int = 100
    ): JSONObject {
        require(target.isNotBlank()) { "target cannot be blank" }
        val dexes = if (!dexName.isNullOrBlank()) listOf(dexName) else listDexNames(session)
        val q = target.lowercase()
        val k = kind.lowercase().trim()
        val maxHits = limit.coerceIn(1, 500)

        val perDexHits = PerfConfig.mapParallel(dexes, PerfConfig.ioWorkerCount()) { dn ->
            val dexHits = mutableListOf<JSONObject>()
            val dex = loadDex(session, dn)
            for (cls in dex.classes) {
                if (dexHits.size >= maxHits) break
                for (m in cls.methods) {
                    if (dexHits.size >= maxHits) break
                    val impl = m.implementation ?: continue
                    var idx = 0
                    for (insn in impl.instructions) {
                        if (dexHits.size >= maxHits) break
                        if (insn is ReferenceInstruction) {
                            val ref = insn.reference
                            when {
                                (k == "all" || k == "method" || k == "methods") && ref is MethodReference -> {
                                    val sig = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                                    if (sig.lowercase().contains(q)) {
                                        dexHits.add(
                                            JSONObject()
                                                .put("kind", "method_call")
                                                .put("dex", dn)
                                                .put("callerClass", cls.type)
                                                .put("callerMethod", "${m.name}(${m.parameterTypes.joinToString("")})${m.returnType}")
                                                .put("instructionIndex", idx)
                                                .put("opcode", insn.opcode.name)
                                                .put("targetRef", sig)
                                        )
                                    }
                                }
                                (k == "all" || k == "field" || k == "fields") && ref is FieldReference -> {
                                    val sig = "${ref.definingClass}->${ref.name}:${ref.type}"
                                    if (sig.lowercase().contains(q)) {
                                        dexHits.add(
                                            JSONObject()
                                                .put("kind", "field_access")
                                                .put("dex", dn)
                                                .put("callerClass", cls.type)
                                                .put("callerMethod", "${m.name}(${m.parameterTypes.joinToString("")})${m.returnType}")
                                                .put("instructionIndex", idx)
                                                .put("opcode", insn.opcode.name)
                                                .put("targetRef", sig)
                                        )
                                    }
                                }
                            }
                        }
                        idx++
                    }
                }
            }
            dexHits
        }
        val hits = JSONArray()
        for (list in perDexHits) {
            for (h in list) {
                if (hits.length() >= maxHits) break
                hits.put(h)
            }
        }
        return JSONObject().put("target", target).put("kind", k).put("count", hits.length()).put("xrefs", hits)
    }

    fun compileSmali(session: Session, smaliSource: String, targetDexName: String? = null): JSONObject {
        val tmpSrcDir = File(session.workDir, "smali_src_${System.currentTimeMillis()}").apply { mkdirs() }
        val tmpCompiledDex = File(session.workDir, "smali_out_${System.currentTimeMillis()}.dex")
        val tmpMergedDex = File(session.workDir, "smali_merged_${System.currentTimeMillis()}.dex")
        try {
            File(tmpSrcDir, "Target.smali").writeText(smaliSource, Charsets.UTF_8)
            val smaliOpts = SmaliOptions().apply {
                apiLevel = 33
                outputDexFile = tmpCompiledDex.absolutePath
                jobs = 1
            }
            val ok = Smali.assemble(smaliOpts, tmpSrcDir.absolutePath)
            if (!ok || !tmpCompiledDex.exists()) {
                throw IllegalArgumentException("Smali syntax/assembly failed — check register count, types, and directives.")
            }

            val compiledDex = DexFileFactory.loadDexFile(tmpCompiledDex, opcodes())
            val newTypes = compiledDex.classes.map { it.type }.toSet()
            require(newTypes.isNotEmpty()) { "No .class compiled from Smali input" }

            val existingDexes = listDexNames(session)
            val resolvedDexName = when {
                targetDexName.equals("new", ignoreCase = true) -> {
                    var n = 2
                    while ("classes$n.dex" in existingDexes) n++
                    "classes$n.dex"
                }
                !targetDexName.isNullOrBlank() -> targetDexName
                else -> {
                    // Find which existing DEX already holds the class, else classes.dex
                    var match: String? = null
                    for (dn in existingDexes) {
                        val d = loadDex(session, dn)
                        if (d.classes.any { it.type in newTypes }) {
                            match = dn
                            break
                        }
                    }
                    match ?: existingDexes.firstOrNull() ?: "classes.dex"
                }
            }

            if (!session.hasEntry(resolvedDexName)) {
                session.stageBytes(resolvedDexName, tmpCompiledDex.readBytes())
            } else {
                val baseDex = loadDex(session, resolvedDexName)
                val pool = DexPool(baseDex.opcodes)
                for (cls in baseDex.classes) {
                    if (cls.type !in newTypes) pool.internClass(cls)
                }
                for (cls in compiledDex.classes) {
                    pool.internClass(cls)
                }
                pool.writeTo(FileDataStore(tmpMergedDex))
                session.stageBytes(resolvedDexName, tmpMergedDex.readBytes())
            }

            val classesArr = JSONArray().apply { newTypes.forEach { put(it) } }
            return JSONObject()
                .put("dex", resolvedDexName)
                .put("compiledClasses", classesArr)
                .put("dexSizeBytes", session.readEffectiveBytes(resolvedDexName).size)
        } finally {
            tmpSrcDir.deleteRecursively()
            tmpCompiledDex.delete()
            tmpMergedDex.delete()
        }
    }

    private fun prioritizedDexList(session: Session, dexName: String?): List<String> {
        val allDexes = listDexNames(session)
        val preferred = dexName?.trim()?.takeIf { it.isNotEmpty() } ?: return allDexes
        return if (preferred in allDexes) {
            listOf(preferred) + allDexes.filter { it != preferred }
        } else {
            allDexes
        }
    }

    fun deleteClass(session: Session, className: String, dexName: String? = null): JSONObject {
        val targetType = normalizeClassDesc(className)
        val dexes = prioritizedDexList(session, dexName)
        for (dn in dexes) {
            val dex = loadDex(session, dn)
            if (dex.classes.any { it.type == targetType }) {
                val tmpOut = File(session.workDir, "dex_del_${System.currentTimeMillis()}.dex")
                try {
                    val pool = DexPool(dex.opcodes)
                    for (cls in dex.classes) {
                        if (cls.type != targetType) pool.internClass(cls)
                    }
                    pool.writeTo(FileDataStore(tmpOut))
                    val bytes = tmpOut.readBytes()
                    session.stageBytes(dn, bytes)
                    return JSONObject()
                        .put("deleted", true)
                        .put("dex", dn)
                        .put("class", targetType)
                        .put("dexSizeBytes", bytes.size)
                } finally {
                    tmpOut.delete()
                }
            }
        }
        throw IllegalArgumentException("Class not found across ${dexes.size} DEX file(s): $targetType")
    }

    fun injectStaticHook(
        session: Session,
        targetClass: String,
        targetMethod: String,
        hookClass: String,
        hookMethod: String,
        dexName: String? = null
    ): JSONObject {
        val targetType = normalizeClassDesc(targetClass)
        val hookType = normalizeClassDesc(hookClass)
        val rawTarget = targetMethod.trim()
        val parenIdx = rawTarget.indexOf('(')
        val matchName = if (parenIdx >= 0) rawTarget.substring(0, parenIdx) else rawTarget
        val matchSig = if (parenIdx >= 0) rawTarget.substring(parenIdx) else null
        val cleanHookMethod = hookMethod.trim().substringBefore('(')
        val dexes = prioritizedDexList(session, dexName)

        for (dn in dexes) {
            val dex = loadDex(session, dn)
            if (dex.classes.none { it.type == targetType }) continue
            var injected = false
            var matchedNoImpl = false
            val rewriter = DexRewriter(object : RewriterModule() {
                override fun getMethodRewriter(rewriters: Rewriters): Rewriter<Method> = object : MethodRewriter(rewriters) {
                    override fun rewrite(value: Method): Method {
                        val base = super.rewrite(value)
                        if (base.definingClass != targetType || base.name != matchName) return base
                        if (matchSig != null) {
                            val sig = "(${base.parameterTypes.joinToString("")})${base.returnType}"
                            val sigOk = sig == matchSig || (matchSig.endsWith(")") && sig.startsWith(matchSig))
                            if (!sigOk) return base
                        }
                        val impl = base.implementation
                        if (impl == null) {
                            matchedNoImpl = true
                            return base
                        }
                        val mutable = MutableMethodImplementation(impl)
                        val ref: MethodReference = ImmutableMethodReference(hookType, cleanHookMethod, emptyList(), "V")
                        mutable.addInstruction(0, BuilderInstruction35c(com.android.tools.smali.dexlib2.Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, ref))
                        injected = true
                        return object : Method by base {
                            override fun getImplementation(): MethodImplementation = mutable
                        }
                    }
                }
            })
            val rewritten = rewriter.dexFileRewriter.rewrite(dex)

            val tmpOut = File(session.workDir, "dex_hook_${System.currentTimeMillis()}.dex")
            try {
                // DexRewriter is lazy; MethodRewriter.rewrite only executes when DexPool writes/consumes it
                DexPool.writeTo(FileDataStore(tmpOut), rewritten)
                require(injected) {
                    if (matchedNoImpl) {
                        "Method $targetType->$rawTarget in $dn is abstract/native (no Dalvik implementation)"
                    } else {
                        "Method $targetType->$rawTarget not found in $dn"
                    }
                }
                val bytes = tmpOut.readBytes()
                session.stageBytes(dn, bytes)
                return JSONObject()
                    .put("dex", dn)
                    .put("target", "$targetType->$rawTarget")
                    .put("hook", "$hookType->$cleanHookMethod()V")
                    .put("dexSizeBytes", bytes.size)
            } finally {
                tmpOut.delete()
            }
        }
        throw IllegalArgumentException("Target class not found across ${dexes.size} DEX file(s): $targetType")
    }

    /**
     * Low-RAM JADX decompilation strictly isolated to 1-4 classes packed into a mini temporary DEX.
     */
    fun decompileJava(session: Session, classNames: List<String>, dexName: String? = null): JSONObject {
        val targets = classNames.map { normalizeClassDesc(it) }.distinct()
        require(targets.isNotEmpty()) { "Provide at least 1 class name" }
        require(targets.size <= 4) { "To avoid mobile OOM, decompile at most 4 classes per call (got ${targets.size})" }

        val targetSet = targets.toSet()
        val found = LinkedHashMap<String, Pair<String, ClassDef>>()
        var usedOpcodes = opcodes()
        val dexes = prioritizedDexList(session, dexName)

        for (dn in dexes) {
            val dex = loadDex(session, dn)
            for (cls in dex.classes) {
                if (cls.type in targetSet && cls.type !in found) {
                    found[cls.type] = dn to cls
                    usedOpcodes = dex.opcodes
                    if (found.size == targetSet.size) break
                }
            }
            if (found.size == targetSet.size) break
        }
        require(found.isNotEmpty()) { "None of the requested classes found: ${targets.joinToString()}" }

        val miniDex = File(session.workDir, "jadx_mini_${System.currentTimeMillis()}.dex")
        try {
            val pool = DexPool(usedOpcodes)
            found.values.forEach { (_, cls) -> pool.internClass(cls) }
            pool.writeTo(FileDataStore(miniDex))

            val args = JadxArgs().apply {
                inputFiles = listOf(miniDex)
                threadsCount = 1
                codeCache = NoOpCodeCache.INSTANCE
                codeWriterProvider = Function { a -> SimpleCodeWriter(a) }
                isLoadJadxClsSetFile = false
                isShowInconsistentCode = true
                val secFlags = JadxSecurityFlag.all()
                secFlags.remove(JadxSecurityFlag.SECURE_XML_PARSER)
                security = JadxSecurity(secFlags)
            }

            val classesOut = JSONArray()
            JadxDecompiler(args).use { jadx ->
                jadx.load()
                for (jCls in jadx.classes) {
                    val desc = "L${jCls.fullName.replace('.', '/')};"
                    val dexSrc = found[desc]?.first ?: ""
                    classesOut.put(
                        JSONObject()
                            .put("class", desc)
                            .put("dex", dexSrc)
                            .put("java", jCls.code)
                    )
                }
            }

            val missing = targets.filter { it !in found }
            return JSONObject()
                .put("count", classesOut.length())
                .put("classes", classesOut)
                .put("missing", JSONArray(missing))
        } finally {
            miniDex.delete()
        }
    }

    fun listClassMembers(session: Session, className: String, dexName: String? = null): JSONObject {
        val targetType = normalizeClassDesc(className)
        val dexes = prioritizedDexList(session, dexName)
        for (dn in dexes) {
            val dex = loadDex(session, dn)
            val cls = dex.classes.firstOrNull { it.type == targetType } ?: continue
            val fields = JSONArray()
            for (f in cls.fields) {
                fields.put(
                    JSONObject()
                        .put("name", f.name)
                        .put("type", f.type)
                        .put("flags", AccessFlags.formatAccessFlagsForField(f.accessFlags))
                )
            }
            val methods = JSONArray()
            for (m in cls.methods) {
                val insnCount = m.implementation?.instructions?.count() ?: 0
                val sig = "${m.name}(${m.parameterTypes.joinToString("")})${m.returnType}"
                methods.put(
                    JSONObject()
                        .put("name", m.name)
                        .put("signature", sig)
                        .put("flags", AccessFlags.formatAccessFlagsForMethod(m.accessFlags))
                        .put("registers", m.implementation?.registerCount ?: 0)
                        .put("instructionCount", insnCount)
                )
            }
            return JSONObject()
                .put("dex", dn)
                .put("class", cls.type)
                .put("superclass", cls.superclass ?: "")
                .put("interfaces", JSONArray(cls.interfaces))
                .put("fields", fields)
                .put("methods", methods)
        }
        throw IllegalArgumentException("Class not found: $targetType")
    }

    private fun paramRegisterWords(m: Method): Int {
        var words = if (AccessFlags.STATIC.isSet(m.accessFlags)) 0 else 1
        for (p in m.parameterTypes) {
            words += if (p == "J" || p == "D") 2 else 1
        }
        return words
    }

    fun patchMethodReturn(
        session: Session,
        targetClass: String,
        targetMethod: String,
        returnKind: String,
        value: String = "",
        dexName: String? = null
    ): JSONObject {
        val targetType = normalizeClassDesc(targetClass)
        val rawTarget = targetMethod.trim()
        val parenIdx = rawTarget.indexOf('(')
        val matchName = if (parenIdx >= 0) rawTarget.substring(0, parenIdx) else rawTarget
        val matchSig = if (parenIdx >= 0) rawTarget.substring(parenIdx) else null
        val kind = returnKind.trim().lowercase()
        val dexes = prioritizedDexList(session, dexName)

        for (dn in dexes) {
            val dex = loadDex(session, dn)
            if (dex.classes.none { it.type == targetType }) continue
            var patched = 0
            var matchedNoImpl = false
            val rewriter = DexRewriter(object : RewriterModule() {
                override fun getMethodRewriter(rewriters: Rewriters): Rewriter<Method> = object : MethodRewriter(rewriters) {
                    override fun rewrite(mVal: Method): Method {
                        val base = super.rewrite(mVal)
                        if (base.definingClass != targetType || base.name != matchName) return base
                        if (matchSig != null) {
                            val sig = "(${base.parameterTypes.joinToString("")})${base.returnType}"
                            val ok = sig == matchSig || (matchSig.endsWith(")") && sig.startsWith(matchSig))
                            if (!ok) return base
                        }
                        if (base.implementation == null) {
                            matchedNoImpl = true
                            return base
                        }
                        val pWords = paramRegisterWords(base)
                        val insns = ArrayList<ImmutableInstruction>(3)
                        val regs: Int
                        when (kind) {
                            "void" -> {
                                regs = maxOf(0, pWords)
                                insns += ImmutableInstruction10x(Opcode.RETURN_VOID)
                            }
                            "bool", "boolean" -> {
                                val bv = if (value.trim().lowercase() in setOf("true", "1", "yes")) 1 else 0
                                regs = pWords + 1
                                insns += ImmutableInstruction11n(Opcode.CONST_4, 0, bv)
                                insns += ImmutableInstruction11x(Opcode.RETURN, 0)
                            }
                            "int", "integer", "byte", "short", "char" -> {
                                val iv = value.trim().toInt()
                                regs = pWords + 1
                                when {
                                    iv in -8..7 -> insns += ImmutableInstruction11n(Opcode.CONST_4, 0, iv)
                                    iv in -32768..32767 -> insns += ImmutableInstruction21s(Opcode.CONST_16, 0, iv)
                                    else -> insns += ImmutableInstruction31i(Opcode.CONST, 0, iv)
                                }
                                insns += ImmutableInstruction11x(Opcode.RETURN, 0)
                            }
                            "long" -> {
                                val lv = value.trim().toLong()
                                regs = pWords + 2
                                insns += ImmutableInstruction51l(Opcode.CONST_WIDE, 0, lv)
                                insns += ImmutableInstruction11x(Opcode.RETURN_WIDE, 0)
                            }
                            "null" -> {
                                regs = pWords + 1
                                insns += ImmutableInstruction11n(Opcode.CONST_4, 0, 0)
                                insns += ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                            }
                            "string", "str" -> {
                                regs = pWords + 1
                                insns += ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(value))
                                insns += ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                            }
                            else -> throw IllegalArgumentException("Unsupported returnKind: $kind (use void|bool|int|long|null|string)")
                        }
                        val newImpl = ImmutableMethodImplementation(regs, insns, emptyList(), emptyList())
                        patched++
                        return object : Method by base {
                            override fun getImplementation(): MethodImplementation = newImpl
                        }
                    }
                }
            })
            val rewritten = rewriter.dexFileRewriter.rewrite(dex)
            val tmpOut = File(session.workDir, "dex_ret_${System.currentTimeMillis()}.dex")
            try {
                DexPool.writeTo(FileDataStore(tmpOut), rewritten)
                require(patched > 0) {
                    if (matchedNoImpl) "Method $targetType->$rawTarget in $dn is abstract/native (no implementation)"
                    else "Method $targetType->$rawTarget not found in $dn"
                }
                val bytes = tmpOut.readBytes()
                session.stageBytes(dn, bytes)
                return JSONObject()
                    .put("dex", dn)
                    .put("class", targetType)
                    .put("method", rawTarget)
                    .put("returnKind", kind)
                    .put("value", value)
                    .put("patchedCount", patched)
                    .put("dexSizeBytes", bytes.size)
            } finally {
                tmpOut.delete()
            }
        }
        throw IllegalArgumentException("Target class not found across ${dexes.size} DEX file(s): $targetType")
    }

    fun quickAuditDex(session: Session): JSONObject {
        val dexes = listDexNames(session)
        val urls = java.util.Collections.synchronizedSet(LinkedHashSet<String>())
        val billingHits = java.util.Collections.synchronizedList(ArrayList<String>())
        val integrityHits = java.util.Collections.synchronizedList(ArrayList<String>())
        val jniMethods = java.util.Collections.synchronizedList(ArrayList<String>())
        val loadedLibs = java.util.Collections.synchronizedSet(LinkedHashSet<String>())
        val frameworks = java.util.Collections.synchronizedSet(LinkedHashSet<String>())

        PerfConfig.mapParallel(dexes, PerfConfig.ioWorkerCount()) { dn ->
            val dex = loadDex(session, dn)
            for (cls in dex.classes) {
                val t = cls.type
                when {
                    t.startsWith("Lcom/unity3d/") -> frameworks.add("Unity")
                    t.startsWith("Lio/flutter/") -> frameworks.add("Flutter")
                    t.startsWith("Lcom/facebook/react/") -> frameworks.add("ReactNative")
                    t.startsWith("Lcom/epicgames/unreal/") -> frameworks.add("UnrealEngine")
                    t.startsWith("Lcom/pairip/") -> frameworks.add("GooglePairIP")
                }
                if (t.contains("Billing", true) || t.contains("InAppBilling", true) || t.contains("LicenseCheck", true)) {
                    if (billingHits.size < 40) billingHits.add("$dn: $t")
                }
                for (m in cls.methods) {
                    if (AccessFlags.NATIVE.isSet(m.accessFlags) && jniMethods.size < 80) {
                        jniMethods.add("$dn: $t->${m.name}(${m.parameterTypes.joinToString("")})${m.returnType}")
                    }
                    val impl = m.implementation ?: continue
                    var prevStr: String? = null
                    for (insn in impl.instructions) {
                        if (insn is Instruction21c || insn is Instruction31c) {
                            val str = ((insn as? ReferenceInstruction)?.reference as? StringReference)?.string
                            if (str != null) {
                                prevStr = str
                                if (urls.size < 50 && (str.startsWith("http://") || str.startsWith("https://"))) {
                                    URL_REGEX.find(str)?.value?.let { urls.add(it.take(180)) }
                                }
                            }
                        } else if (insn is ReferenceInstruction) {
                            val mr = insn.reference as? MethodReference ?: continue
                            val mSig = "${mr.definingClass}->${mr.name}"
                            if (mSig == "Ljava/lang/System;->loadLibrary" && prevStr != null && loadedLibs.size < 40) {
                                loadedLibs.add(prevStr)
                            }
                            if ((mSig.contains("getPackageInfo") || mSig.contains("GET_SIGNATURES") ||
                                        mSig.contains("SigningInfo") || mSig.contains("isDebuggerConnected")) &&
                                integrityHits.size < 40
                            ) {
                                integrityHits.add("$dn: $t->${m.name} calls $mSig")
                            }
                        }
                    }
                }
            }
        }

        val entries = session.listAllEntryNames()
        if (entries.any { it.endsWith("libil2cpp.so") }) frameworks.add("Unity-IL2CPP")
        if (entries.any { it.endsWith("libUE4.so") || it.endsWith("libUnreal.so") }) frameworks.add("Unreal-Native")
        if (entries.any { it.endsWith("libflutter.so") }) frameworks.add("Flutter-Dart")
        if (entries.any { it.contains("pairip", true) }) frameworks.add("GooglePairIP")

        return JSONObject()
            .put("dexCount", dexes.size)
            .put("frameworksAndProtections", JSONArray(frameworks.sorted()))
            .put("loadedNativeLibraries", JSONArray(loadedLibs.sorted()))
            .put("urlsSample", JSONArray(urls.toList().sorted()))
            .put("billingAndLicenseClasses", JSONArray(billingHits.sorted()))
            .put("integrityAndSignatureChecks", JSONArray(integrityHits.sorted()))
            .put("nativeJniMethods", JSONArray(jniMethods.sorted()))
    }
}
