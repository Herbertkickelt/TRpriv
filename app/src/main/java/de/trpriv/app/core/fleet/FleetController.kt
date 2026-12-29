package de.trpriv.app.core.fleet

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID

@Serializable
data class AgentTask(
    val taskId: String,
    val campaignId: String,
    val targetId: String,
    val host: String,
    val ports: String,
    val createdAt: Long = 0
)

@Serializable
data class Agent(
    val id: String,
    val name: String,
    val token: String,
    val createdAt: Long = 0,
    val lastSeen: Long = 0,
    val pendingTasks: List<AgentTask> = emptyList(),
    val completedTasks: Int = 0
)

@Serializable
private data class PollResponse(val task: AgentTask? = null)

data class AgentReport(
    val agentId: String,
    val host: String,
    val openPorts: List<Int>,
    val timestamp: Long
)

/**
 * Agent-Server (Bot-Fleet): minimales HTTP-API auf ServerSocket.
 * Agenten (Python-Script) pullen Aufgaben und liefern Ergebnisse.
 * Token-geschützt, transparent geloggt – nur für autorisierte Hosts.
 */
class FleetController {

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Any()

    private val _agents = MutableStateFlow<List<Agent>>(emptyList())
    val agents: StateFlow<List<Agent>> = _agents.asStateFlow()

    private val _reports = MutableStateFlow<List<AgentReport>>(emptyList())
    val reports: StateFlow<List<AgentReport>> = _reports.asStateFlow()

    private val _serverRunning = MutableStateFlow(false)
    val serverRunning: StateFlow<Boolean> = _serverRunning.asStateFlow()

    private val _serverLog = MutableStateFlow<List<String>>(emptyList())
    val serverLog: StateFlow<List<String>> = _serverLog.asStateFlow()

    @Volatile
    var port: Int = 8020

    private var serverSocket: ServerSocket? = null
    private var serverJob: Job? = null

    fun addAgent(name: String): Agent {
        val agent = Agent(
            id = UUID.randomUUID().toString(),
            name = name.trim(),
            token = UUID.randomUUID().toString(),
            createdAt = System.currentTimeMillis()
        )
        _agents.value = _agents.value + agent
        log("Agent «${agent.name}» angelegt (ID ${agent.id.take(8)} …)")
        return agent
    }

    fun removeAgent(id: String) {
        _agents.value = _agents.value.filter { it.id != id }
        log("Agent $id entfernt")
    }

    fun queueTask(agentId: String, task: AgentTask) {
        synchronized(lock) {
            _agents.value = _agents.value.map {
                if (it.id == agentId) it.copy(pendingTasks = it.pendingTasks + task) else it
            }
        }
        log("Task queued: ${task.host} (${task.ports})")
    }

    private fun popTask(agentId: String): AgentTask? {
        var popped: AgentTask? = null
        synchronized(lock) {
            _agents.value = _agents.value.map {
                if (it.id == agentId) {
                    val queue = it.pendingTasks
                    if (queue.isNotEmpty()) {
                        popped = queue.first()
                        it.copy(pendingTasks = queue.drop(1))
                    } else it
                } else it
            }
        }
        return popped
    }

    fun startServer() {
        if (serverJob?.isActive == true) return
        val port = this.port
        serverJob = scope.launch {
            try {
                val ss = ServerSocket(port)
                serverSocket = ss
                _serverRunning.value = true
                log("Agent-Server läuft auf Port $port")
                while (true) {
                    val client = ss.accept()
                    scope.launch { handleClient(client) }
                }
            } catch (e: Exception) {
                log("Server gestoppt: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                _serverRunning.value = false
                serverSocket = null
            }
        }
    }

    fun stopServer() {
        runCatching { serverSocket?.close() }
        serverJob?.cancel()
        log("Agent-Server gestoppt")
    }

    private suspend fun handleClient(client: Socket) = client.use { s ->
        try {
            s.soTimeout = 15000
            val reader = BufferedReader(InputStreamReader(s.getInputStream()))
            val requestLine = reader.readLine() ?: return
            val parts = requestLine.split(" ")
            if (parts.size < 2) return
            val method = parts[0]
            val path = parts[1].substringBefore('?')

            val headers = mutableMapOf<String, String>()
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isBlank()) break
                val idx = line.indexOf(':')
                if (idx > 0) {
                    headers[line.substring(0, idx).trim().lowercase()] =
                        line.substring(idx + 1).trim()
                }
            }
            val body = readBody(reader, headers)

            val seg = path.trim('/').split('/')
            when {
                seg.size >= 3 && seg[0] == "agent" -> {
                    val agentId = seg[1]
                    val action = seg[2]
                    val agent = _agents.value.firstOrNull { it.id == agentId }
                    val token = headers["x-agent-token"] ?: ""
                    if (agent == null || token != agent.token) {
                        respond(s, 403, "{\"error\":\"unauthorized\"}")
                        log("403 ${agentId.take(8)} … $action")
                    } else {
                        when (action) {
                            "register" -> {
                                touch(agentId)
                                respond(s, 200, "{\"ok\":true,\"fleet\":\"TRpriv\"}")
                                log("register ${agent.name}")
                            }
                            "poll" -> {
                                val task = popTask(agentId)
                                respond(s, 200, json.encodeToString(PollResponse(task)))
                                touch(agentId)
                                log("poll ${agent.name}: ${task?.host ?: "kein Task"}")
                            }
                            "result" -> {
                                if (method != "POST") {
                                    respond(s, 405, "{\"error\":\"method\"}")
                                } else {
                                    val report = parseReport(agentId, body)
                                    if (report != null) {
                                        _reports.value = _reports.value + report
                                        completeTask(agentId)
                                        touch(agentId)
                                        log("result ${agent.name}: ${report.host} → ${report.openPorts.joinToString()}")
                                        respond(s, 200, "{\"ok\":true}")
                                    } else {
                                        respond(s, 400, "{\"error\":\"bad json\"}")
                                    }
                                }
                            }
                            else -> respond(s, 404, "{\"error\":\"not found\"}")
                        }
                    }
                }
                path == "/" || path.isEmpty() -> {
                    respond(s, 200, "TRpriv Fleet Server – ${_agents.value.size} Agent(en)")
                }
                else -> respond(s, 404, "{\"error\":\"not found\"}")
            }
        } catch (e: Exception) {
            log("Client-Fehler: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun readBody(reader: BufferedReader, headers: Map<String, String>): String {
        val len = headers["content-length"]?.toIntOrNull() ?: 0
        if (len <= 0) return ""
        val sb = StringBuilder()
        var read = 0
        val buf = CharArray(minOf(len, 8192))
        while (read < len) {
            val n = reader.read(buf, 0, minOf(buf.size, len - read))
            if (n < 0) break
            sb.append(buf, 0, n)
            read += n
        }
        return sb.toString()
    }

    private fun parseReport(agentId: String, body: String): AgentReport? = runCatching {
        val obj = json.parseToJsonElement(body) as? JsonObject ?: return null
        val host = (obj["host"] as? JsonPrimitive)?.content ?: return null
        val ports = (obj["openPorts"] as? kotlinx.serialization.json.JsonArray)
            ?.mapNotNull { el ->
                (el as? JsonPrimitive)?.content?.toIntOrNull()
            } ?: emptyList()
        AgentReport(agentId, host, ports, System.currentTimeMillis())
    }.getOrNull()

    private fun respond(s: Socket, status: Int, body: String) {
        val bytes = body.toByteArray(Charsets.UTF_8)
        val reason = when (status) {
            200 -> "OK"; 400 -> "Bad Request"; 403 -> "Forbidden"
            405 -> "Method Not Allowed"; else -> "Not Found"
        }
        val out = s.getOutputStream()
        out.write(
            ("HTTP/1.1 $status $reason\r\nContent-Type: application/json; charset=utf-8\r\n" +
                "Content-Length: ${bytes.size}\r\nConnection: close\r\n\r\n").toByteArray()
        )
        out.write(bytes)
        out.flush()
    }

    private fun touch(agentId: String) {
        _agents.value = _agents.value.map {
            if (it.id == agentId) it.copy(lastSeen = System.currentTimeMillis()) else it
        }
    }

    private fun completeTask(agentId: String) {
        _agents.value = _agents.value.map {
            if (it.id == agentId) it.copy(completedTasks = it.completedTasks + 1) else it
        }
    }

    private fun log(line: String) {
        _serverLog.value = (_serverLog.value + line).takeLast(200)
    }
}
