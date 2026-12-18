package com.modmcp.app.core.arsc

import com.modmcp.app.core.session.ModSessionManager.Session
import com.reandroid.apk.AndroidFrameworks
import com.reandroid.arsc.chunk.PackageBlock
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.coder.ValueCoder
import com.reandroid.arsc.value.Entry
import com.reandroid.arsc.value.ValueType
import org.json.JSONArray
import org.json.JSONObject
import org.xmlpull.v1.XmlPullParserFactory
import java.io.ByteArrayInputStream
import java.io.StringReader
import java.util.concurrent.ConcurrentHashMap

/**
 * Full AndroidManifest.xml, binary XML (res/layout, res/xml, etc.), and resources.arsc editor
 * powered directly by REAndroid/ARSCLib (no aapt2 required).
 */
object ManifestArscEngine {

    private data class CachedTable(val stamp: Long, val table: TableBlock, val hasArsc: Boolean)

    private val frameworkTable: TableBlock? by lazy {
        runCatching {
            (AndroidFrameworks.getBestMatch(34) ?: AndroidFrameworks.getLatest())?.tableBlock
        }.getOrNull()
    }

    private val tableCache = ConcurrentHashMap<String, CachedTable>()

    private fun loadTableBlockFresh(session: Session, fallbackPkgName: String? = null): Pair<TableBlock, Boolean> {
        val hasArsc = session.hasEntry("resources.arsc")
        val table = if (hasArsc) {
            val bytes = session.readEffectiveBytes("resources.arsc")
            TableBlock.load(ByteArrayInputStream(bytes))
        } else {
            TableBlock().apply {
                getOrCreatePackage(0x7f, fallbackPkgName ?: "com.modmcp.placeholder")
            }
        }
        frameworkTable?.let { runCatching { table.addFramework(it) } }
        return table to hasArsc
    }

    private fun loadTableBlock(session: Session, fallbackPkgName: String? = null): Pair<TableBlock, Boolean> {
        if (fallbackPkgName != null) return loadTableBlockFresh(session, fallbackPkgName)
        val stamp = session.arscStamp.get()
        val cached = tableCache[session.id]
        if (cached != null && cached.stamp == stamp) {
            return cached.table to cached.hasArsc
        }
        val (fresh, hasArsc) = loadTableBlockFresh(session, null)
        if (tableCache.size > 6) tableCache.clear()
        tableCache[session.id] = CachedTable(stamp, fresh, hasArsc)
        return fresh to hasArsc
    }

    private fun loadManifestBlock(session: Session, pkg: PackageBlock?): AndroidManifestBlock {
        val bytes = session.readEffectiveBytes("AndroidManifest.xml")
        return AndroidManifestBlock().apply {
            if (pkg != null) setPackageBlock(pkg)
            readBytes(ByteArrayInputStream(bytes))
            if (pkg != null) setPackageBlock(pkg)
        }
    }

    fun getManifestInfo(session: Session): JSONObject {
        val (table, _) = loadTableBlock(session)
        val pkg = table.pickOne(0x7f) ?: table.pickOne()
        val manifest = loadManifestBlock(session, pkg)
        val appEl = manifest.applicationElement

        fun boolAttr(attrName: String): Boolean? {
            val attr = appEl?.searchAttributeByName(attrName) ?: return null
            return runCatching { attr.valueAsBoolean }.getOrNull()
        }

        val perms = JSONArray()
        manifest.usesPermissions.forEach { perms.put(it) }

        val activities = JSONArray()
        manifest.listActivities().forEach { el ->
            val n = el.searchAttributeByName("name")?.valueAsString ?: ""
            if (n.isNotEmpty()) activities.put(n)
        }

        val services = JSONArray()
        manifest.listApplicationElementsByTag("service").forEach { el ->
            el.searchAttributeByName("name")?.valueAsString?.let { services.put(it) }
        }

        val receivers = JSONArray()
        manifest.listApplicationElementsByTag("receiver").forEach { el ->
            el.searchAttributeByName("name")?.valueAsString?.let { receivers.put(it) }
        }

        val providers = JSONArray()
        manifest.listApplicationElementsByTag("provider").forEach { el ->
            el.searchAttributeByName("name")?.valueAsString?.let { providers.put(it) }
        }

        return JSONObject()
            .put("packageName", manifest.packageName ?: "")
            .put("versionCode", manifest.versionCode ?: -1)
            .put("versionName", manifest.versionName ?: "")
            .put("applicationName", appEl?.searchAttributeByName("name")?.valueAsString ?: "")
            .put("applicationLabel", runCatching { manifest.applicationLabelString }.getOrNull() ?: "")
            .put("debuggable", boolAttr("debuggable") ?: false)
            .put("allowBackup", boolAttr("allowBackup") ?: true)
            .put("usesCleartextTraffic", boolAttr("usesCleartextTraffic") ?: false)
            .put("extractNativeLibs", runCatching { manifest.isExtractNativeLibs }.getOrNull())
            .put("mainActivity", runCatching { manifest.mainActivity?.searchAttributeByName("name")?.valueAsString }.getOrNull() ?: "")
            .put("permissions", perms)
            .put("activities", activities)
            .put("services", services)
            .put("receivers", receivers)
            .put("providers", providers)
    }

    fun decodeXml(session: Session, entryPath: String): String {
        val clean = entryPath.trim().trimStart('/')
        val (table, _) = loadTableBlock(session)
        val pkg = table.pickOne(0x7f) ?: table.pickOne()
        if (clean == "AndroidManifest.xml") {
            return loadManifestBlock(session, pkg).serializeToXml()
        }
        val bytes = session.readEffectiveBytes(clean)
        val doc = ResXmlDocument()
        if (pkg != null) doc.setPackageBlock(pkg)
        doc.readBytes(ByteArrayInputStream(bytes))
        if (pkg != null) doc.setPackageBlock(pkg)
        return doc.serializeToXml()
    }

    fun encodeXml(session: Session, entryPath: String, xmlText: String): Int {
        val clean = entryPath.trim().trimStart('/')
        val (table, _) = loadTableBlock(session)
        val pkg = table.pickOne(0x7f) ?: table.pickOne()
            ?: throw IllegalStateException("No PackageBlock available for binary XML encoding")

        val factory = XmlPullParserFactory.newInstance().apply { isNamespaceAware = true }
        val parser = factory.newPullParser()
        parser.setInput(StringReader(xmlText))

        val doc: ResXmlDocument = if (clean == "AndroidManifest.xml") AndroidManifestBlock() else ResXmlDocument()
        doc.setPackageBlock(pkg)
        doc.parse(parser)
        doc.refreshFull()
        val encoded = doc.bytes
        session.stageBytes(clean, encoded)
        return encoded.size
    }

    fun patchXml(
        session: Session,
        entryPath: String,
        findText: String,
        replaceText: String,
        replaceAll: Boolean = false
    ): JSONObject {
        require(findText.isNotEmpty()) { "findText cannot be empty" }
        val xml = decodeXml(session, entryPath)
        val count = countOccurrences(xml, findText)
        require(count > 0) { "Target snippet not found in $entryPath" }
        val updated = if (replaceAll) xml.replace(findText, replaceText) else xml.replaceFirst(findText, replaceText)
        val bytes = encodeXml(session, entryPath, updated)
        return JSONObject()
            .put("path", entryPath.trim().trimStart('/'))
            .put("replacements", if (replaceAll) count else 1)
            .put("compiledBytes", bytes)
    }

    private fun countOccurrences(haystack: String, needle: String): Int {
        var idx = 0
        var c = 0
        while (true) {
            idx = haystack.indexOf(needle, idx)
            if (idx < 0) return c
            c++
            idx += needle.length
        }
    }

    fun patchManifestFlags(
        session: Session,
        packageName: String? = null,
        versionCode: Int? = null,
        versionName: String? = null,
        applicationName: String? = null,
        debuggable: Boolean? = null,
        allowBackup: Boolean? = null,
        usesCleartextTraffic: Boolean? = null,
        extractNativeLibs: Boolean? = null,
        addPermissions: List<String> = emptyList(),
        removePermissions: List<String> = emptyList(),
        removeComponentNames: List<String> = emptyList()
    ): JSONObject {
        val (table, _) = loadTableBlock(session, packageName)
        val pkg = table.pickOne(0x7f) ?: table.pickOne()
        val manifest = loadManifestBlock(session, pkg)

        packageName?.takeIf { it.isNotBlank() }?.let { manifest.packageName = it }
        versionCode?.let { manifest.setVersionCode(it) }
        versionName?.takeIf { it.isNotBlank() }?.let { manifest.versionName = it }

        val appEl = manifest.orCreateApplicationElement
        applicationName?.takeIf { it.isNotBlank() }?.let {
            appEl.getOrCreateAndroidAttribute("name", 0x01010003).setValueAsString(it)
        }
        debuggable?.let { manifest.setDebuggable(it) }
        allowBackup?.let { appEl.getOrCreateAndroidAttribute("allowBackup", 0x01010280).setValueAsBoolean(it) }
        usesCleartextTraffic?.let { appEl.getOrCreateAndroidAttribute("usesCleartextTraffic", 0x010104ec).setValueAsBoolean(it) }
        extractNativeLibs?.let { manifest.setExtractNativeLibs(it) }

        for (p in addPermissions) {
            if (p.isNotBlank() && manifest.getUsesPermission(p) == null) {
                manifest.addUsesPermission(p)
            }
        }
        for (p in removePermissions) {
            val el = manifest.getUsesPermission(p)
            if (el != null) manifest.manifestElement.remove(el)
        }
        if (removeComponentNames.isNotEmpty()) {
            val targets = removeComponentNames.toSet()
            for (tag in listOf("activity", "activity-alias", "service", "receiver", "provider")) {
                for (el in manifest.listApplicationElementsByTag(tag).toList()) {
                    val cName = el.searchAttributeByName("name")?.valueAsString ?: ""
                    if (cName in targets) appEl.remove(el)
                }
            }
        }

        manifest.refreshFull()
        session.stageBytes("AndroidManifest.xml", manifest.bytes)
        return getManifestInfo(session)
    }

    fun listResources(
        session: Session,
        typeFilter: String? = null,
        nameFilter: String? = null,
        idHex: String? = null,
        limit: Int = 150,
        offset: Int = 0
    ): JSONObject {
        val (table, hasArsc) = loadTableBlock(session)
        if (!hasArsc) throw IllegalStateException("APK does not contain resources.arsc")

        val tFilter = typeFilter?.lowercase()?.takeIf { it.isNotBlank() }
        val nFilter = nameFilter?.lowercase()?.takeIf { it.isNotBlank() }
        val targetId = idHex?.trim()?.removePrefix("0x")?.toLongOrNull(16)?.toInt()

        val items = JSONArray()
        var matched = 0
        val maxItems = limit.coerceIn(1, 500)
        val skip = offset.coerceAtLeast(0)

        for (pkg in table.listPackages()) {
            for (pair in pkg.listSpecTypePairs()) {
                val typeName = pair.typeName ?: continue
                if (tFilter != null && typeName.lowercase() != tFilter) continue
                for (tb in pair) {
                    val qual = tb.qualifiers ?: ""
                    for (entry in tb.listEntries(true)) {
                        if (entry.isNull) continue
                        val eName = entry.name ?: ""
                        val resId = entry.resourceId
                        if (targetId != null && resId != targetId) continue
                        if (nFilter != null && !eName.lowercase().contains(nFilter)) continue

                        if (matched >= skip && items.length() < maxItems) {
                            items.put(entryToJson(pkg, entry, qual))
                        }
                        matched++
                    }
                }
            }
        }
        return JSONObject()
            .put("totalMatched", matched)
            .put("offset", skip)
            .put("returned", items.length())
            .put("items", items)
    }

    fun getResource(session: Session, type: String?, name: String?, idHex: String?): JSONObject {
        val (table, hasArsc) = loadTableBlock(session)
        if (!hasArsc) throw IllegalStateException("APK does not contain resources.arsc")
        val targetId = idHex?.trim()?.removePrefix("0x")?.toLongOrNull(16)?.toInt()

        val results = JSONArray()
        for (pkg in table.listPackages()) {
            for (pair in pkg.listSpecTypePairs()) {
                val tName = pair.typeName ?: continue
                if (type != null && type.isNotBlank() && tName != type) continue
                for (tb in pair) {
                    val qual = tb.qualifiers ?: ""
                    for (entry in tb.listEntries(true)) {
                        if (entry.isNull) continue
                        val matchId = targetId != null && entry.resourceId == targetId
                        val matchName = name != null && name.isNotBlank() && entry.name == name
                        if (matchId || (targetId == null && matchName)) {
                            results.put(entryToJson(pkg, entry, qual))
                        }
                    }
                }
            }
        }
        return JSONObject().put("count", results.length()).put("entries", results)
    }

    fun setResource(
        session: Session,
        type: String,
        name: String,
        value: String,
        valueKind: String = "auto",
        qualifier: String = ""
    ): JSONObject {
        val (table, hasArsc) = loadTableBlockFresh(session)
        if (!hasArsc) throw IllegalStateException("APK does not contain resources.arsc")
        val pkg = table.pickOne(0x7f) ?: table.pickOne()
            ?: throw IllegalStateException("No PackageBlock in resources.arsc")

        val entry: Entry = pkg.getOrCreate(qualifier, type, name)
            ?: throw IllegalStateException("Cannot create/find resource $type/$name")

        when (valueKind.lowercase().trim()) {
            "string", "str" -> entry.setValueAsString(value)
            "bool", "boolean" -> entry.setValueAsBoolean(value.toBoolean())
            "int", "integer", "dec" -> entry.setValueAsRaw(ValueType.DEC, value.toInt())
            "ref", "reference" -> {
                val id = value.trim().removePrefix("0x").toLong(16).toInt()
                entry.setValueAsReference(id)
            }
            else -> {
                if (type == "string") {
                    entry.setValueAsString(value)
                } else {
                    val enc = ValueCoder.encode(value)
                    if (enc != null && enc.error == null) {
                        entry.setValueAsRaw(enc.valueType, enc.value)
                    } else {
                        entry.setValueAsString(value)
                    }
                }
            }
        }
        table.refreshFull()
        val rebuilt = table.bytes
        session.stageBytes("resources.arsc", rebuilt)
        tableCache.remove(session.id)
        return entryToJson(pkg, entry, qualifier).put("arscSizeBytes", rebuilt.size)
    }

    fun resolveResourceId(session: Session, query: String): JSONObject {
        val (table, hasArsc) = loadTableBlock(session)
        if (!hasArsc) throw IllegalStateException("APK does not contain resources.arsc")
        val q = query.trim()
        require(q.isNotEmpty()) { "query cannot be blank" }

        val hexId = when {
            q.startsWith("0x", ignoreCase = true) -> q.removePrefix("0x").removePrefix("0X").toLongOrNull(16)?.toInt()
            q.all { it.isDigit() } -> q.toLongOrNull()?.toInt()
            else -> null
        }

        if (hexId != null) {
            return getResource(session, null, null, "0x" + Integer.toHexString(hexId))
                .put("query", q)
                .put("resolvedBy", "resource_id")
        }

        val norm = q.removePrefix("@")
        val slash = norm.indexOf('/')
        val (tName, eName) = if (slash > 0) norm.substring(0, slash) to norm.substring(slash + 1) else null to norm
        return getResource(session, tName, eName, null)
            .put("query", q)
            .put("resolvedBy", "type_name")
    }

    private fun entryToJson(pkg: PackageBlock, entry: Entry, qualifier: String): JSONObject {
        val rv = entry.resValue
        val vt = rv?.valueType
        val decoded = when {
            rv == null -> "(complex/bag)"
            vt == ValueType.STRING -> entry.valueAsString ?: ""
            vt == ValueType.BOOLEAN -> entry.valueAsBoolean?.toString() ?: ""
            vt == ValueType.REFERENCE -> "0x" + Integer.toHexString(rv.data)
            vt != null -> runCatching { ValueCoder.decode(vt, rv.data) }.getOrNull()
                ?: ("0x" + Integer.toHexString(rv.data))
            else -> "0x" + Integer.toHexString(rv.data)
        }
        return JSONObject()
            .put("idHex", "0x" + Integer.toHexString(entry.resourceId))
            .put("package", pkg.name ?: "")
            .put("type", entry.typeName ?: "")
            .put("name", entry.name ?: "")
            .put("qualifier", qualifier)
            .put("valueType", vt?.name ?: "COMPLEX")
            .put("value", decoded)
    }
}
