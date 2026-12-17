package com.modmcp.app.core.dex

import com.android.tools.smali.baksmali.Baksmali
import com.android.tools.smali.baksmali.BaksmaliOptions
import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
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
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.rewriter.DexRewriter
import com.android.tools.smali.dexlib2.rewriter.MethodRewriter
import com.android.tools.smali.dexlib2.rewriter.Rewriter
import com.android.tools.smali.dexlib2.rewriter.RewriterModule
import com.android.tools.smali.dexlib2.rewriter.Rewriters
import com.android.tools.smali.dexlib2.writer.io.FileDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.android.tools.smali.smali.Smali
import com.android.tools.smali.smali.SmaliOptions
import com.modmcp.app.core.session.ModSessionManager.Session
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Full DEX / Smali engine powered by smali + baksmali + dexlib2 3.0.10.
 */
object DexSmaliEngine {

    private fun opcodes(): Opcodes = Opcodes.forApi(33)

    fun listDexNames(session: Session): List<String> =
        session.listAllEntryNames()
            .filter { it.matches(Regex("^classes\\d*\\.dex$")) }
            .sortedWith(compareBy<String> {
                if (it == "classes.dex") 1 else it.removePrefix("classes").removeSuffix(".dex").toIntOrNull() ?: 999
            })

    private fun loadDex(session: Session, dexName: String): DexFile {
        val f = File(session.workDir, "_tmp_read_$dexName").apply {
            parentFile?.mkdirs()
            writeBytes(session.readEffectiveBytes(dexName))
        }
        return try {
            DexFileFactory.loadDexFile(f, opcodes())
        } finally {
            f.delete()
        }
    }

    fun listDexFiles(session: Session): JSONArray {
        val out = JSONArray()
        for (name in listDexNames(session)) {
            val bytes = session.readEffectiveBytes(name)
            val dex = loadDex(session, name)
            out.put(
                JSONObject()
                    .put("name", name)
                    .put("sizeBytes", bytes.size)
                    .put("classCount", dex.classes.size)
            )
        }
        return out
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
        val hits = JSONArray()

        for (dn in dexes) {
            if (hits.length() >= maxHits) break
            val dex = loadDex(session, dn)
            for (cls in dex.classes) {
                if (hits.length() >= maxHits) break
                if ((sc == "all" || sc == "classes") && cls.type.lowercase().contains(q)) {
                    hits.put(JSONObject().put("kind", "class").put("dex", dn).put("class", cls.type))
                }
                if (sc == "all" || sc == "fields") {
                    for (f in cls.fields) {
                        if (hits.length() >= maxHits) break
                        if (f.name.lowercase().contains(q) || f.type.lowercase().contains(q)) {
                            hits.put(
                                JSONObject().put("kind", "field").put("dex", dn)
                                    .put("class", cls.type).put("name", f.name).put("type", f.type)
                            )
                        }
                    }
                }
                if (sc == "all" || sc == "methods" || sc == "strings") {
                    for (m in cls.methods) {
                        if (hits.length() >= maxHits) break
                        if ((sc == "all" || sc == "methods") && m.name.lowercase().contains(q)) {
                            hits.put(
                                JSONObject().put("kind", "method").put("dex", dn)
                                    .put("class", cls.type).put("method", "${m.name}(${m.parameterTypes.joinToString("")})${m.returnType}")
                            )
                        }
                        if (sc == "all" || sc == "strings") {
                            val impl = m.implementation ?: continue
                            for (insn in impl.instructions) {
                                if (hits.length() >= maxHits) break
                                val str = when (insn) {
                                    is Instruction21c -> (insn.reference as? StringReference)?.string
                                    is Instruction31c -> (insn.reference as? StringReference)?.string
                                    else -> null
                                }
                                if (str != null && str.lowercase().contains(q)) {
                                    hits.put(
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
        val hits = JSONArray()

        for (dn in dexes) {
            if (hits.length() >= maxHits) break
            val dex = loadDex(session, dn)
            for (cls in dex.classes) {
                if (hits.length() >= maxHits) break
                for (m in cls.methods) {
                    if (hits.length() >= maxHits) break
                    val impl = m.implementation ?: continue
                    var idx = 0
                    for (insn in impl.instructions) {
                        if (hits.length() >= maxHits) break
                        if (insn is ReferenceInstruction) {
                            val ref = insn.reference
                            when {
                                (k == "all" || k == "method" || k == "methods") && ref is MethodReference -> {
                                    val sig = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                                    if (sig.lowercase().contains(q)) {
                                        hits.put(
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
                                        hits.put(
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
}
