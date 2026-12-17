package com.modmcp.app.ui

import android.Manifest
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import com.modmcp.app.ModMcpApp
import com.modmcp.app.R
import com.modmcp.app.core.session.ModSessionManager
import com.modmcp.app.core.storage.WorkspaceSandbox
import com.modmcp.app.mcp.McpForegroundService
import com.modmcp.app.mcp.ModToolRegistry
import com.uamt.mcp.NativeEngine
import com.uamt.mcp.R2Engine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.NetworkInterface

class MainActivity : ComponentActivity() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    private lateinit var tvMcpBadge: TextView
    private lateinit var tvEngineStatus: TextView
    private lateinit var tabMcp: View
    private lateinit var tabStudio: View
    private lateinit var tabBuild: View
    private lateinit var navMcp: TextView
    private lateinit var navStudio: TextView
    private lateinit var navBuild: TextView

    // Tab 1 (MCP & Sandbox)
    private lateinit var tvSafFolderStatus: TextView
    private lateinit var btnPickSafFolder: Button
    private lateinit var btnRevokeSaf: Button
    private lateinit var tvSessionStatus: TextView
    private lateinit var btnPickWorkspaceApk: Button
    private lateinit var etPort: EditText
    private lateinit var cbLanBind: CheckBox
    private lateinit var cbWriteApproval: CheckBox
    private lateinit var tvMcpUrlAndToken: TextView
    private lateinit var btnToggleMcp: Button
    private lateinit var btnCopyMcpConfig: Button

    // Tab 2 (Tools Studio)
    private lateinit var etToolSearch: EditText
    private lateinit var llToolCategories: LinearLayout
    private lateinit var llToolCards: LinearLayout
    private var selectedCategory = "All"

    // Tab 3 (Build & Logs)
    private lateinit var tvDiffSummary: TextView
    private lateinit var llDiffList: LinearLayout
    private lateinit var btnRefreshDiffs: Button
    private lateinit var btnBuildApk: Button
    private lateinit var btnInstallLastApk: Button
    private lateinit var btnCopyLog: TextView
    private lateinit var btnClearLog: TextView
    private lateinit var svLog: ScrollView
    private lateinit var tvLogOutput: TextView

    private var lastBuiltApkUri: Uri? = null

    private val safTreePicker = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) {
            WorkspaceSandbox.saveAuthorizedFolder(this, uri)
            ModMcpApp.log("Authorized single SAF workspace folder: ${WorkspaceSandbox.getAuthorizedDisplayName(this)}")
            refreshAllStatus()
        }
    }

    private val notifPermLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        startOrStopMcpServer()
    }

    private val logListener = { runOnUiThread { refreshLogs() } }
    private val serverListener = { runOnUiThread { refreshAllStatus() } }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        bindViews()
        setupNavigation()
        setupMcpTab()
        setupStudioTab()
        setupBuildTab()

        ModToolRegistry.onApprovalRequested = { req ->
            runOnUiThread { showWriteApprovalDialog(req) }
        }
        ModMcpApp.addLogListener(logListener)
        ModMcpApp.addServerListener(serverListener)

        scope.launch(Dispatchers.IO) {
            val asmOk = NativeEngine.isAvailable()
            val r2Ok = R2Engine.isAvailable()
            if (r2Ok) runCatching { R2Engine.ensureSleighDir(applicationContext) }
            withContext(Dispatchers.Main) {
                tvEngineStatus.text = "Engines: Capstone/Keystone=${if (asmOk) "OK" else "ERR"} • R2/Ghidra=${if (r2Ok) "OK" else "ERR"} • ARSCLib + Smali 3.0.10"
            }
        }

        refreshAllStatus()
        refreshLogs()
    }

    override fun onDestroy() {
        ModMcpApp.removeLogListener(logListener)
        ModMcpApp.removeServerListener(serverListener)
        ModToolRegistry.onApprovalRequested = null
        scope.cancel()
        super.onDestroy()
    }

    private fun bindViews() {
        tvMcpBadge = findViewById(R.id.tvMcpBadge)
        tvEngineStatus = findViewById(R.id.tvEngineStatus)
        tabMcp = findViewById(R.id.tabMcp)
        tabStudio = findViewById(R.id.tabStudio)
        tabBuild = findViewById(R.id.tabBuild)
        navMcp = findViewById(R.id.navMcp)
        navStudio = findViewById(R.id.navStudio)
        navBuild = findViewById(R.id.navBuild)

        tvSafFolderStatus = findViewById(R.id.tvSafFolderStatus)
        btnPickSafFolder = findViewById(R.id.btnPickSafFolder)
        btnRevokeSaf = findViewById(R.id.btnRevokeSaf)
        tvSessionStatus = findViewById(R.id.tvSessionStatus)
        btnPickWorkspaceApk = findViewById(R.id.btnPickWorkspaceApk)
        etPort = findViewById(R.id.etPort)
        cbLanBind = findViewById(R.id.cbLanBind)
        cbWriteApproval = findViewById(R.id.cbWriteApproval)
        tvMcpUrlAndToken = findViewById(R.id.tvMcpUrlAndToken)
        btnToggleMcp = findViewById(R.id.btnToggleMcp)
        btnCopyMcpConfig = findViewById(R.id.btnCopyMcpConfig)

        etToolSearch = findViewById(R.id.etToolSearch)
        llToolCategories = findViewById(R.id.llToolCategories)
        llToolCards = findViewById(R.id.llToolCards)

        tvDiffSummary = findViewById(R.id.tvDiffSummary)
        llDiffList = findViewById(R.id.llDiffList)
        btnRefreshDiffs = findViewById(R.id.btnRefreshDiffs)
        btnBuildApk = findViewById(R.id.btnBuildApk)
        btnInstallLastApk = findViewById(R.id.btnInstallLastApk)
        btnCopyLog = findViewById(R.id.btnCopyLog)
        btnClearLog = findViewById(R.id.btnClearLog)
        svLog = findViewById(R.id.svLog)
        tvLogOutput = findViewById(R.id.tvLogOutput)
    }

    private fun setupNavigation() {
        fun selectTab(idx: Int) {
            tabMcp.visibility = if (idx == 0) View.VISIBLE else View.GONE
            tabStudio.visibility = if (idx == 1) View.VISIBLE else View.GONE
            tabBuild.visibility = if (idx == 2) View.VISIBLE else View.GONE
            navMcp.isSelected = idx == 0
            navStudio.isSelected = idx == 1
            navBuild.isSelected = idx == 2
            if (idx == 2) refreshDiffs()
        }
        navMcp.setOnClickListener { selectTab(0) }
        navStudio.setOnClickListener { selectTab(1) }
        navBuild.setOnClickListener { selectTab(2) }
        navStudio.text = "Tools (${ModToolRegistry.tools.size})"
        selectTab(0)
    }

    private fun setupMcpTab() {
        btnPickSafFolder.setOnClickListener {
            safTreePicker.launch(WorkspaceSandbox.getAuthorizedTreeUri(this))
        }
        btnRevokeSaf.setOnClickListener {
            WorkspaceSandbox.clearAuthorizedFolder(this)
            ModMcpApp.log("Cleared authorized SAF workspace folder.")
            refreshAllStatus()
        }
        btnPickWorkspaceApk.setOnClickListener { showApkPickerDialog() }

        cbWriteApproval.setOnCheckedChangeListener { _, checked ->
            ModToolRegistry.requireWriteApproval = checked
            ModMcpApp.log("Write/Build manual UI approval = $checked")
        }
        cbLanBind.setOnCheckedChangeListener { _, _ -> refreshMcpBanner() }

        btnToggleMcp.setOnClickListener {
            if (McpForegroundService.isRunning()) {
                McpForegroundService.stopServer(this)
            } else {
                if (Build.VERSION.SDK_INT >= 33 &&
                    ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                ) {
                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    startOrStopMcpServer()
                }
            }
        }

        btnCopyMcpConfig.setOnClickListener {
            val port = etPort.text.toString().toIntOrNull() ?: 8765
            val token = ModMcpApp.getOrCreateToken(this)
            val host = if (cbLanBind.isChecked) (getDeviceLanIp() ?: "127.0.0.1") else "127.0.0.1"
            val cfg = JSONObject().put(
                "mcpServers",
                JSONObject().put(
                    "modmcp",
                    JSONObject()
                        .put("type", "http")
                        .put("url", "http://$host:$port/mcp")
                        .put("headers", JSONObject().put("Authorization", "Bearer $token"))
                )
            ).toString(2)
            copyText("ModMCP Config", cfg)
        }
    }

    private fun startOrStopMcpServer() {
        if (WorkspaceSandbox.getAuthorizedTreeUri(this) == null) {
            Toast.makeText(this, "Grant a single SAF workspace folder first!", Toast.LENGTH_LONG).show()
            return
        }
        val port = etPort.text.toString().toIntOrNull()?.coerceIn(1024, 65535) ?: 8765
        etPort.setText(port.toString())
        McpForegroundService.startServer(this, port, cbLanBind.isChecked)
    }

    private fun showApkPickerDialog() {
        if (WorkspaceSandbox.getAuthorizedTreeUri(this) == null) {
            Toast.makeText(this, "Tap 'Grant Folder Access' first!", Toast.LENGTH_SHORT).show()
            return
        }
        scope.launch(Dispatchers.IO) {
            val pkgs = runCatching {
                WorkspaceSandbox.listFiles(this@MainActivity).filter { f ->
                    !f.isDirectory && f.name.lowercase().let {
                        it.endsWith(".apk") || it.endsWith(".xapk") || it.endsWith(".apks") || it.endsWith(".apkm") || it.endsWith(".zip")
                    }
                }
            }.getOrElse { emptyList() }
            withContext(Dispatchers.Main) {
                if (pkgs.isEmpty()) {
                    Toast.makeText(this@MainActivity, "No .apk/.xapk/.apks/.apkm files found in authorized folder.", Toast.LENGTH_LONG).show()
                    return@withContext
                }
                val labels = pkgs.map { f ->
                    val tag = if (f.name.lowercase().endsWith(".apk")) "[APK]" else "[BUNDLE->APK]"
                    "$tag ${f.relativePath} (${f.sizeBytes / (1024 * 1024)} MB)"
                }.toTypedArray()
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Open APK or Merge Split Bundle")
                    .setItems(labels) { _, which ->
                        val picked = pkgs[which].relativePath
                        val isApk = picked.lowercase().endsWith(".apk")
                        val tool = if (isApk) "apk_open_session" else "apk_merge_bundle"
                        val args = if (isApk) {
                            JSONObject().put("apkPath", picked)
                        } else {
                            Toast.makeText(this@MainActivity, "Merging bundle $picked to single APK...", Toast.LENGTH_SHORT).show()
                            JSONObject().put("bundlePath", picked).put("autoOpenSession", true)
                        }
                        scope.launch(Dispatchers.IO) {
                            val res = ModToolRegistry.execute(this@MainActivity, tool, args, fromMcp = false)
                            withContext(Dispatchers.Main) {
                                if (!res.optBoolean("ok")) {
                                    Toast.makeText(this@MainActivity, res.optString("error"), Toast.LENGTH_LONG).show()
                                } else {
                                    val msg = if (isApk) "Session opened: $picked" else "Merged & opened: ${res.getJSONObject("result").optString("outputWorkspacePath")}"
                                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                                }
                                refreshAllStatus()
                            }
                        }
                    }
                    .show()
            }
        }
    }

    private fun setupStudioTab() {
        val cats = ModToolRegistry.listCategories()
        llToolCategories.removeAllViews()
        for (cat in cats) {
            val chip = TextView(this).apply {
                text = cat
                textSize = 11f
                setPadding(dp(12), dp(6), dp(12), dp(6))
                background = ContextCompat.getDrawable(context, R.drawable.bg_pill_selector)
                setTextColor(ContextCompat.getColor(context, R.color.text_primary))
                isSelected = (cat == selectedCategory)
                val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
                lp.marginEnd = dp(6)
                layoutParams = lp
                setOnClickListener {
                    selectedCategory = cat
                    for (i in 0 until llToolCategories.childCount) {
                        val v = llToolCategories.getChildAt(i) as TextView
                        v.isSelected = (v.text == cat)
                    }
                    renderToolCards()
                }
            }
            llToolCategories.addView(chip)
        }

        etToolSearch.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { renderToolCards() }
            override fun afterTextChanged(s: Editable?) {}
        })
        renderToolCards()
    }

    private fun renderToolCards() {
        val q = etToolSearch.text.toString().trim().lowercase()
        val list = ModToolRegistry.tools.filter { t ->
            (selectedCategory == "All" || t.category == selectedCategory) &&
                (q.isEmpty() || t.name.lowercase().contains(q) || t.description.lowercase().contains(q))
        }

        llToolCards.removeAllViews()
        for (tool in list) {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = ContextCompat.getDrawable(context, R.drawable.bg_card)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
                lp.bottomMargin = dp(8)
                layoutParams = lp
                setOnClickListener { showToolRunnerDialog(tool) }
            }
            val top = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val tvName = TextView(this).apply {
                text = tool.name
                textSize = 13f
                setTypeface(null, android.graphics.Typeface.BOLD)
                setTextColor(ContextCompat.getColor(context, R.color.text_primary))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val tvTag = TextView(this).apply {
                text = if (tool.isWriteOp) "WRITE" else "READ"
                textSize = 10f
                setTextColor(ContextCompat.getColor(context, if (tool.isWriteOp) R.color.accent_amber else R.color.accent_green))
            }
            top.addView(tvName)
            top.addView(tvTag)

            val tvDesc = TextView(this).apply {
                text = "${tool.category} • ${tool.description}"
                textSize = 11f
                setTextColor(ContextCompat.getColor(context, R.color.text_secondary))
                setPadding(0, dp(3), 0, 0)
            }
            card.addView(top)
            card.addView(tvDesc)
            llToolCards.addView(card)
        }
    }

    private fun showToolRunnerDialog(tool: ModToolRegistry.ToolDef) {
        val view = layoutInflater.inflate(R.layout.dialog_tool_runner, null)
        view.findViewById<TextView>(R.id.tvRunnerTitle).text = tool.name
        view.findViewById<TextView>(R.id.tvRunnerDesc).text = tool.description

        val llParams = view.findViewById<LinearLayout>(R.id.llRunnerParams)
        val btnRun = view.findViewById<Button>(R.id.btnRunTool)
        val btnCopyOut = view.findViewById<Button>(R.id.btnCopyToolOutput)
        val tvOut = view.findViewById<TextView>(R.id.tvRunnerOutput)

        val fieldGetters = LinkedHashMap<String, () -> Any?>()
        for (p in tool.params) {
            val lbl = TextView(this).apply {
                text = "${p.name} (${p.type})${if (p.required) " *" else ""}: ${p.description}"
                textSize = 11f
                setTextColor(ContextCompat.getColor(context, R.color.text_secondary))
                setPadding(0, dp(4), 0, dp(2))
            }
            llParams.addView(lbl)

            if (p.type == "boolean") {
                val cb = CheckBox(this).apply {
                    text = p.name
                    isChecked = p.defaultValue.equals("true", ignoreCase = true)
                    setTextColor(ContextCompat.getColor(context, R.color.text_primary))
                }
                llParams.addView(cb)
                fieldGetters[p.name] = { cb.isChecked }
            } else {
                val et = EditText(this).apply {
                    background = ContextCompat.getDrawable(context, R.drawable.bg_input)
                    setPadding(dp(10), dp(6), dp(10), dp(6))
                    setTextColor(ContextCompat.getColor(context, R.color.text_primary))
                    setHintTextColor(ContextCompat.getColor(context, R.color.text_muted))
                    textSize = 12f
                    hint = p.defaultValue.ifEmpty { p.type }
                    setText(p.defaultValue)
                    if (p.name in setOf("xml", "smali", "content", "asm")) {
                        minLines = 3
                        maxLines = 8
                        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
                    } else if (p.type == "integer") {
                        inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_SIGNED
                    }
                }
                llParams.addView(et)
                fieldGetters[p.name] = {
                    val v = et.text.toString()
                    when (p.type) {
                        "integer" -> v.trim().toIntOrNull()
                        "array" -> runCatching { JSONArray(v.ifBlank { "[]" }) }.getOrNull()
                        else -> v.takeIf { it.isNotEmpty() }
                    }
                }
            }
        }

        btnRun.setOnClickListener {
            val args = JSONObject()
            for ((k, getter) in fieldGetters) {
                val v = getter()
                if (v != null) args.put(k, v)
            }
            btnRun.isEnabled = false
            tvOut.text = "Running ${tool.name}..."
            scope.launch(Dispatchers.IO) {
                val res = ModToolRegistry.execute(this@MainActivity, tool.name, args, fromMcp = false)
                val formatted = res.toString(2)
                withContext(Dispatchers.Main) {
                    btnRun.isEnabled = true
                    tvOut.text = formatted
                    refreshAllStatus()
                    refreshDiffs()
                }
            }
        }

        btnCopyOut.setOnClickListener { copyText(tool.name, tvOut.text.toString()) }

        AlertDialog.Builder(this)
            .setView(view)
            .setPositiveButton("Close", null)
            .show()
    }

    private fun setupBuildTab() {
        btnRefreshDiffs.setOnClickListener { refreshDiffs() }
        btnBuildApk.setOnClickListener {
            btnBuildApk.isEnabled = false
            scope.launch(Dispatchers.IO) {
                val res = ModToolRegistry.execute(this@MainActivity, "apk_build_and_sign", JSONObject(), fromMcp = false)
                withContext(Dispatchers.Main) {
                    btnBuildApk.isEnabled = true
                    if (res.optBoolean("ok")) {
                        val r = res.getJSONObject("result")
                        lastBuiltApkUri = runCatching { Uri.parse(r.getString("outputUri")) }.getOrNull()
                        Toast.makeText(
                            this@MainActivity,
                            "Built ${r.getString("outputWorkspacePath")} (${r.getLong("elapsedMs")} ms)",
                            Toast.LENGTH_LONG
                        ).show()
                    } else {
                        Toast.makeText(this@MainActivity, res.optString("error"), Toast.LENGTH_LONG).show()
                    }
                    refreshDiffs()
                }
            }
        }
        btnInstallLastApk.setOnClickListener {
            val uri = lastBuiltApkUri
            if (uri == null) {
                Toast.makeText(this, "Build an output APK first.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            runCatching { startActivity(intent) }.onFailure {
                Toast.makeText(this, "Installer error: ${it.message}", Toast.LENGTH_LONG).show()
            }
        }
        btnCopyLog.setOnClickListener { copyText("ModMCP Logs", ModMcpApp.getLogsText()) }
        btnClearLog.setOnClickListener { ModMcpApp.clearLogs() }
    }

    private fun refreshAllStatus() {
        val safName = WorkspaceSandbox.getAuthorizedDisplayName(this)
        if (safName != null) {
            tvSafFolderStatus.text = "Authorized Folder: $safName\n(Locked: MCP cannot read/write outside this folder)"
            tvSafFolderStatus.setTextColor(ContextCompat.getColor(this, R.color.accent_green))
        } else {
            tvSafFolderStatus.text = "No workspace folder authorized yet — tap 'Grant Folder Access'"
            tvSafFolderStatus.setTextColor(ContextCompat.getColor(this, R.color.accent_amber))
        }

        val activeId = ModSessionManager.activeSessionId
        val sess = activeId?.let { runCatching { ModSessionManager.resolveSession(it) }.getOrNull() }
        if (sess != null) {
            val diffs = sess.listStagedEntries().size + sess.removals.size
            tvSessionStatus.text = "Session: ${sess.id}\nSource: ${sess.workspaceRelPath} (${sess.sourceApk.length() / 1024} KB)\nStaged Changes: $diffs"
        } else {
            tvSessionStatus.text = "No active APK session"
        }
        refreshMcpBanner()
    }

    private fun refreshMcpBanner() {
        val running = McpForegroundService.isRunning()
        val port = etPort.text.toString().toIntOrNull() ?: 8765
        val host = if (cbLanBind.isChecked) (getDeviceLanIp() ?: "0.0.0.0") else "127.0.0.1"
        val token = ModMcpApp.getOrCreateToken(this)

        tvMcpBadge.text = if (running) "MCP ON :$port" else "MCP OFF"
        tvMcpBadge.isSelected = running
        tvMcpBadge.setTextColor(ContextCompat.getColor(this, if (running) R.color.accent_green else R.color.text_secondary))

        btnToggleMcp.text = if (running) "Stop MCP Server" else "Start MCP Server"
        btnToggleMcp.background = ContextCompat.getDrawable(this, if (running) R.drawable.bg_btn_danger else R.drawable.bg_btn_success)

        tvMcpUrlAndToken.text = "Streamable HTTP: http://$host:$port/mcp\nSSE: http://$host:$port/mcp/sse?token=$token\nBearer Token: $token"
    }

    private fun refreshDiffs() {
        llDiffList.removeAllViews()
        val sess = ModSessionManager.activeSessionId?.let { runCatching { ModSessionManager.resolveSession(it) }.getOrNull() }
        if (sess == null) {
            tvDiffSummary.text = "No active session"
            return
        }
        val staged = sess.listStagedEntries()
        val removed = sess.removals.toList()
        tvDiffSummary.text = "${staged.size} modified/added • ${removed.size} deleted"

        fun addRow(path: String, label: String) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, dp(3), 0, dp(3))
            }
            val tv = TextView(this).apply {
                text = "$label $path"
                textSize = 11f
                setTextColor(ContextCompat.getColor(context, R.color.text_secondary))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val btnRev = TextView(this).apply {
                text = "Revert"
                textSize = 11f
                setTextColor(ContextCompat.getColor(context, R.color.accent_red))
                setPadding(dp(8), dp(2), dp(4), dp(2))
                setOnClickListener {
                    ModToolRegistry.execute(this@MainActivity, "apk_revert_entry", JSONObject().put("entryPath", path), false)
                    refreshDiffs()
                    refreshAllStatus()
                }
            }
            row.addView(tv)
            row.addView(btnRev)
            llDiffList.addView(row)
        }
        staged.keys.sorted().forEach { addRow(it, "[MOD]") }
        removed.sorted().forEach { addRow(it, "[DEL]") }
    }

    private fun showWriteApprovalDialog(req: ModToolRegistry.PendingApproval) {
        AlertDialog.Builder(this)
            .setTitle("MCP Requests Write Permission")
            .setMessage("Tool: ${req.toolName}\n\nArgs:\n${req.argsSummary}")
            .setCancelable(false)
            .setPositiveButton("Allow") { _, _ ->
                req.approved = true
                req.latch.countDown()
            }
            .setNegativeButton("Deny") { _, _ ->
                req.approved = false
                req.latch.countDown()
            }
            .show()
    }

    private fun refreshLogs() {
        tvLogOutput.text = ModMcpApp.getLogsText()
        svLog.post { svLog.fullScroll(View.FOCUS_DOWN) }
    }

    private fun copyText(label: String, content: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, content))
        Toast.makeText(this, "$label copied!", Toast.LENGTH_SHORT).show()
    }

    private fun getDeviceLanIp(): String? = runCatching {
        NetworkInterface.getNetworkInterfaces().toList()
            .flatMap { it.inetAddresses.toList() }
            .firstOrNull { !it.isLoopbackAddress && it.hostAddress?.contains('.') == true }
            ?.hostAddress
    }.getOrNull()

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}
