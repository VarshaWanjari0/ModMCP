package com.modmcp.app

import android.app.Application
import android.content.Context
import com.modmcp.app.mcp.ModToolRegistry
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList

class ModMcpApp : Application() {

    companion object {
        private const val PREFS = "modmcp_prefs"
        private const val KEY_TOKEN = "mcp_token"

        private val logs = CopyOnWriteArrayList<String>()
        private val logListeners = CopyOnWriteArrayList<() -> Unit>()
        private val serverListeners = CopyOnWriteArrayList<() -> Unit>()

        fun getOrCreateToken(context: Context): String {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val existing = prefs.getString(KEY_TOKEN, null)
            if (!existing.isNullOrBlank()) return existing
            val created = UUID.randomUUID().toString().replace("-", "")
            prefs.edit().putString(KEY_TOKEN, created).apply()
            return created
        }

        fun regenerateToken(context: Context): String {
            val created = UUID.randomUUID().toString().replace("-", "")
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(KEY_TOKEN, created).apply()
            return created
        }

        fun log(line: String) {
            val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
            logs.add("[$ts] $line")
            while (logs.size > 300) logs.removeAt(0)
            logListeners.forEach { runCatching { it() } }
        }

        fun clearLogs() {
            logs.clear()
            logListeners.forEach { runCatching { it() } }
        }

        fun getLogsText(): String = logs.joinToString("\n")

        fun addLogListener(cb: () -> Unit) { logListeners.add(cb) }
        fun removeLogListener(cb: () -> Unit) { logListeners.remove(cb) }

        fun addServerListener(cb: () -> Unit) { serverListeners.add(cb) }
        fun removeServerListener(cb: () -> Unit) { serverListeners.remove(cb) }
        fun notifyServerChanged() { serverListeners.forEach { runCatching { it() } } }
    }

    override fun onCreate() {
        super.onCreate()
        ModToolRegistry.onToolExecuted = { tool, fromMcp, ok, summary ->
            val src = if (fromMcp) "MCP" else "UI"
            val tag = if (ok) "OK" else "ERR"
            log("[$src][$tag] $tool -> $summary")
        }
        log("ModMCP initialized (${ModToolRegistry.tools.size} tools ready)")
    }
}
