package com.modmcp.app.mcp

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import com.modmcp.app.ModMcpApp
import com.modmcp.app.R
import com.modmcp.app.ui.MainActivity

class McpForegroundService : Service() {

    companion object {
        private const val CHANNEL_ID = "modmcp_server"
        private const val NOTIF_ID = 4101
        private const val ACTION_START = "com.modmcp.app.START_MCP"
        private const val ACTION_STOP = "com.modmcp.app.STOP_MCP"

        @Volatile
        private var server: McpHttpServer? = null

        fun isRunning(): Boolean = server?.isRunning == true

        fun startServer(context: Context, port: Int, lanAccess: Boolean) {
            val intent = Intent(context, McpForegroundService::class.java).apply {
                action = ACTION_START
                putExtra("port", port)
                putExtra("lan", lanAccess)
            }
            context.startForegroundService(intent)
        }

        fun stopServer(context: Context) {
            context.startService(Intent(context, McpForegroundService::class.java).apply { action = ACTION_STOP })
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            server?.stop()
            server = null
            ModMcpApp.notifyServerChanged()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        val port = intent?.getIntExtra("port", 8765) ?: 8765
        val lan = intent?.getBooleanExtra("lan", false) ?: false
        val token = ModMcpApp.getOrCreateToken(this)

        createNotificationChannel()
        val notif = buildNotification("http://${if (lan) "0.0.0.0" else "127.0.0.1"}:$port/mcp")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIF_ID, notif)
        }

        if (server?.isRunning != true) {
            runCatching {
                val srv = McpHttpServer(applicationContext, port, lan, token) { msg ->
                    ModMcpApp.log("[MCP] $msg")
                }
                srv.start()
                server = srv
            }.onFailure { err ->
                ModMcpApp.log("[MCP] Failed to start: ${err.message}")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
        ModMcpApp.notifyServerChanged()
        return START_STICKY
    }

    override fun onDestroy() {
        server?.stop()
        server = null
        ModMcpApp.notifyServerChanged()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "ModMCP Server", NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    private fun buildNotification(url: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, McpForegroundService::class.java).apply { action = ACTION_STOP }, PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tools)
            .setContentTitle("ModMCP Server Active")
            .setContentText(url)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "Stop", stopIntent).build())
            .setOngoing(true)
            .build()
    }
}
