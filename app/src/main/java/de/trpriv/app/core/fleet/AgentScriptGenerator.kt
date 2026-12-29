package de.trpriv.app.core.fleet

/**
 * Erzeugt das Python-Agent-Script für autorisierte Hosts.
 * Transparent: Vordergrund-Prozess, Konsolen-Logging, keine Persistenz/Tarnung.
 */
object AgentScriptGenerator {

    fun generate(agent: Agent, serverUrl: String): String {
        val url = serverUrl.trim().trimEnd('/')
        val safeName = agent.name.lineSequence().firstOrNull()?.take(40) ?: "agent"
        return """#!/usr/bin/env python3
# TRpriv-Agent «$safeName» – nur auf Systemen mit schriftlicher Autorisierung einsetzen.
# Transparent: laeuft im Vordergrund (Strg+C beendet), loggt auf der Konsole,
# keine Persistenz, keine Tarnung, keine Rechteausweitung.
import json, socket, time, urllib.request

SERVER = "$url"
AGENT_ID = "${agent.id}"
TOKEN = "${agent.token}"

def http(path, data=None):
    req = urllib.request.Request(
        SERVER + path,
        data=(json.dumps(data).encode() if data is not None else None),
        headers={"X-Agent-Token": TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.read().decode()

def scan(host, ports):
    found = []
    for spec in str(ports).split(","):
        spec = spec.strip()
        if not spec:
            continue
        if "-" in spec:
            a, b = spec.split("-", 1)
            portlist = range(int(a), int(b) + 1)
        else:
            portlist = [int(spec)]
        for p in portlist:
            try:
                s = socket.create_connection((host, p), timeout=1.0)
                found.append(p)
                s.close()
            except OSError:
                pass
    return found

print("[*] TRpriv-Agent verbindet sich mit", SERVER)
try:
    http("/agent/%s/register" % AGENT_ID, {"agent": AGENT_ID})
    print("[*] Registriert.")
except Exception as exc:
    print("[!]", exc)

while True:
    try:
        answer = json.loads(http("/agent/%s/poll" % AGENT_ID))
        task = answer.get("task")
        if task:
            print("[+] Task:", task.get("host"), task.get("ports"))
            result = scan(task["host"], task["ports"])
            http("/agent/%s/result" % AGENT_ID,
                 {"type": "portscan", "host": task["host"], "openPorts": result})
            print("[+] Ergebnis gesendet:", result)
    except Exception as exc:
        print("[-]", exc)
    time.sleep(5)
"""
    }
}
