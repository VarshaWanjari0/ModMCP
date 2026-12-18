package com.modmcp.app.mcp

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Pure-Kotlin lightweight MCP Server supporting both:
 *  - Streamable HTTP (`POST /mcp`)
 *  - Legacy HTTP+SSE (`GET /mcp/sse` + `POST /mcp/messages?sessionId=...`)
 *  - Health check (`GET /health`)
 *
 * Protected by an auto-generated Bearer token and localhost-only default binding (`127.0.0.1`).
 */
class McpHttpServer(
    private val context: Context,
    val port: Int,
    val bindAllInterfaces: Boolean,
    val authToken: String,
    private val onLog: (String) -> Unit
) {

    @Volatile
    var isRunning = false
        private set

    private var serverSocket: ServerSocket? = null
    private var pool: ExecutorService? = null
    private var acceptThread: Thread? = null

    private val sseClients = ConcurrentHashMap<String, OutputStream>()

    private val cachedToolsListJson: JSONObject by lazy {
        val list = JSONArray()
        ModToolRegistry.tools.forEach { list.put(it.toMcpSchemaJson()) }
        JSONObject().put("tools", list)
    }

    private val cachedToolsRestBytes: ByteArray by lazy {
        cachedToolsListJson.toString().toByteArray(Charsets.UTF_8)
    }

    fun start() {
        if (isRunning) return
        val bindAddr = InetAddress.getByName(if (bindAllInterfaces) "0.0.0.0" else "127.0.0.1")
        val ss = ServerSocket(port, 32, bindAddr)
        serverSocket = ss
        pool = Executors.newCachedThreadPool()
        isRunning = true

        onLog("MCP HTTP server listening on http://${bindAddr.hostAddress}:$port/mcp (${ModToolRegistry.tools.size} tools)")

        acceptThread = Thread({
            while (isRunning && !ss.isClosed) {
                try {
                    val client = ss.accept()
                    pool?.execute { handleClient(client) }
                } catch (_: Throwable) {
                    if (isRunning) break
                }
            }
        }, "ModMCP-Accept").apply { start() }
    }

    fun stop() {
        isRunning = false
        sseClients.values.forEach { runCatching { it.close() } }
        sseClients.clear()
        runCatching { serverSocket?.close() }
        serverSocket = null
        pool?.shutdownNow()
        pool = null
        onLog("MCP HTTP server stopped.")
    }

    private fun handleClient(socket: Socket) {
        var keepAliveSse = false
        try {
            socket.soTimeout = 30_000
            socket.tcpNoDelay = true
            val inp = BufferedInputStream(socket.getInputStream(), 16384)
            val out = socket.getOutputStream()

            val requestLine = readLineCrlf(inp) ?: return
            val parts = requestLine.split(' ')
            if (parts.size < 2) return
            val method = parts[0].uppercase()
            val fullTarget = parts[1]
            val qIdx = fullTarget.indexOf('?')
            val path = if (qIdx >= 0) fullTarget.substring(0, qIdx) else fullTarget
            val queryStr = if (qIdx >= 0) fullTarget.substring(qIdx + 1) else ""

            val headers = LinkedHashMap<String, String>()
            while (true) {
                val hLine = readLineCrlf(inp) ?: break
                if (hLine.isEmpty()) break
                val colon = hLine.indexOf(':')
                if (colon > 0) {
                    headers[hLine.substring(0, colon).trim().lowercase()] = hLine.substring(colon + 1).trim()
                }
            }

            if (method == "OPTIONS") {
                writeResponse(out, 204, "text/plain", ByteArray(0))
                return
            }

            if (method == "GET" && path == "/health") {
                val health = JSONObject()
                    .put("ok", true)
                    .put("server", "ModMCP")
                    .put("toolCount", ModToolRegistry.tools.size)
                writeResponse(out, 200, "application/json", health.toString().toByteArray(Charsets.UTF_8))
                return
            }

            // Verify Bearer token for all MCP / tool endpoints
            if (!isAuthorized(headers, queryStr)) {
                val err = JSONObject().put("error", "Unauthorized: missing or invalid Bearer token")
                writeResponse(out, 401, "application/json", err.toString().toByteArray(Charsets.UTF_8))
                return
            }

            if (method == "GET" && path == "/tools") {
                writeResponse(out, 200, "application/json", cachedToolsRestBytes)
                return
            }

            // Legacy SSE stream endpoint
            if (method == "GET" && (path == "/mcp/sse" || path == "/sse")) {
                keepAliveSse = true
                socket.soTimeout = 0
                val sid = UUID.randomUUID().toString().replace("-", "").take(12)
                sseClients[sid] = out
                val hdr = "HTTP/1.1 200 OK\r\n" +
                    "Content-Type: text/event-stream\r\n" +
                    "Cache-Control: no-cache\r\n" +
                    "Connection: keep-alive\r\n" +
                    "Access-Control-Allow-Origin: *\r\n\r\n"
                out.write(hdr.toByteArray(Charsets.US_ASCII))
                sendSseEvent(out, "endpoint", "/mcp/messages?sessionId=$sid&token=$authToken")
                while (isRunning && !socket.isClosed) {
                    Thread.sleep(15_000)
                    out.write(": ping\n\n".toByteArray(Charsets.US_ASCII))
                    out.flush()
                }
                sseClients.remove(sid)
                return
            }

            val contentLen = headers["content-length"]?.toIntOrNull()?.coerceIn(0, 16 * 1024 * 1024) ?: 0
            val bodyBytes = if (contentLen > 0) readExactBytes(inp, contentLen) else ByteArray(0)

            if (method == "POST" && (path == "/mcp" || path == "/mcp/messages")) {
                val bodyStr = String(bodyBytes, Charsets.UTF_8).trim()
                if (bodyStr.isEmpty()) {
                    writeResponse(out, 400, "application/json", """{"error":"Empty body"}""".toByteArray())
                    return
                }
                val reqJson = JSONObject(bodyStr)
                val respJson = processJsonRpc(reqJson)
                if (path == "/mcp/messages") {
                    val sid = parseQueryParam(queryStr, "sessionId")
                    val sseOut = sid?.let { sseClients[it] }
                    if (sseOut != null && respJson != null) {
                        synchronized(sseOut) { sendSseEvent(sseOut, "message", respJson.toString()) }
                        writeResponse(out, 202, "text/plain", "Accepted".toByteArray())
                        return
                    }
                }
                if (respJson == null) {
                    writeResponse(out, 202, "application/json", ByteArray(0))
                } else {
                    writeResponse(out, 200, "application/json", respJson.toString().toByteArray(Charsets.UTF_8))
                }
                return
            }

            writeResponse(out, 404, "application/json", """{"error":"Not found"}""".toByteArray())
        } catch (t: Throwable) {
            if (!keepAliveSse && isRunning) {
                runCatching {
                    val err = JSONObject().put("error", t.message ?: "Internal server error")
                    writeResponse(socket.getOutputStream(), 500, "application/json", err.toString().toByteArray(Charsets.UTF_8))
                }
            }
        } finally {
            if (!keepAliveSse) runCatching { socket.close() }
        }
    }

    private fun processJsonRpc(req: JSONObject): JSONObject? {
        val id = if (req.has("id")) req.get("id") else null
        val method = req.optString("method")
        val params = req.optJSONObject("params") ?: JSONObject()

        if (method.startsWith("notifications/")) return null

        return try {
            val result: Any = when (method) {
                "initialize" -> JSONObject()
                    .put("protocolVersion", "2024-11-05")
                    .put("capabilities", JSONObject().put("tools", JSONObject().put("listChanged", false)))
                    .put("serverInfo", JSONObject().put("name", "ModMCP").put("version", "1.1.0"))
                "ping" -> JSONObject()
                "tools/list" -> cachedToolsListJson
                "tools/call" -> {
                    val toolName = params.optString("name")
                    val toolArgs = params.optJSONObject("arguments") ?: JSONObject()
                    val res = ModToolRegistry.execute(context, toolName, toolArgs, fromMcp = true)
                    val ok = res.optBoolean("ok", false)
                    val text = if (ok) res.get("result").toString() else res.optString("error", "Failed")
                    JSONObject()
                        .put("content", JSONArray().put(JSONObject().put("type", "text").put("text", text)))
                        .put("isError", !ok)
                }
                else -> return jsonRpcError(id, -32601, "Method not found: $method")
            }
            JSONObject()
                .put("jsonrpc", "2.0")
                .put("id", id ?: JSONObject.NULL)
                .put("result", result)
        } catch (t: Throwable) {
            jsonRpcError(id, -32000, t.message ?: "Execution failed")
        }
    }

    private fun jsonRpcError(id: Any?, code: Int, message: String): JSONObject =
        JSONObject()
            .put("jsonrpc", "2.0")
            .put("id", id ?: JSONObject.NULL)
            .put("error", JSONObject().put("code", code).put("message", message))

    private fun isAuthorized(headers: Map<String, String>, queryStr: String): Boolean {
        if (authToken.isBlank()) return true
        val auth = headers["authorization"]
        if (auth != null && auth.startsWith("Bearer ", ignoreCase = true)) {
            if (auth.substring(7).trim() == authToken) return true
        }
        if (headers["x-modmcp-token"] == authToken) return true
        if (parseQueryParam(queryStr, "token") == authToken) return true
        return false
    }

    private fun parseQueryParam(query: String, key: String): String? {
        if (query.isBlank()) return null
        for (pair in query.split('&')) {
            val eq = pair.indexOf('=')
            if (eq > 0 && pair.substring(0, eq) == key) return pair.substring(eq + 1)
        }
        return null
    }

    private fun sendSseEvent(out: OutputStream, event: String, data: String) {
        val msg = "event: $event\ndata: $data\n\n"
        out.write(msg.toByteArray(Charsets.UTF_8))
        out.flush()
    }

    private fun writeResponse(out: OutputStream, status: Int, contentType: String, body: ByteArray) {
        val statusText = when (status) {
            200 -> "OK"
            202 -> "Accepted"
            204 -> "No Content"
            400 -> "Bad Request"
            401 -> "Unauthorized"
            404 -> "Not Found"
            else -> "Internal Server Error"
        }
        val hdr = "HTTP/1.1 $status $statusText\r\n" +
            "Content-Type: $contentType; charset=utf-8\r\n" +
            "Content-Length: ${body.size}\r\n" +
            "Access-Control-Allow-Origin: *\r\n" +
            "Access-Control-Allow-Headers: Content-Type, Authorization, X-ModMCP-Token\r\n" +
            "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n" +
            "Connection: close\r\n\r\n"
        out.write(hdr.toByteArray(Charsets.US_ASCII))
        if (body.isNotEmpty()) out.write(body)
        out.flush()
    }

    private fun readLineCrlf(inp: BufferedInputStream): String? {
        val baos = ByteArrayOutputStream(128)
        var prevCr = false
        while (true) {
            val b = inp.read()
            if (b == -1) return if (baos.size() == 0) null else baos.toString("UTF-8")
            if (b == '\n'.code) {
                val bytes = baos.toByteArray()
                val len = if (prevCr && bytes.isNotEmpty()) bytes.size - 1 else bytes.size
                return String(bytes, 0, len, Charsets.UTF_8)
            }
            prevCr = (b == '\r'.code)
            baos.write(b)
        }
    }

    private fun readExactBytes(inp: BufferedInputStream, len: Int): ByteArray {
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val n = inp.read(buf, off, len - off)
            if (n <= 0) break
            off += n
        }
        return if (off == len) buf else buf.copyOf(off)
    }
}
