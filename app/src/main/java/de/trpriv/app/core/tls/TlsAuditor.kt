package de.trpriv.app.core.tls

import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.URL
import java.security.cert.X509Certificate
import java.util.UUID
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * TLS-Audit: Protokollversionen, Cipher-Suite, Zertifikat (Ablauf, Self-Signed,
 * Hostname, Signatur, Schlüssellänge) und HSTS – rein lesende Prüfung.
 */
object TlsAuditor {

    private const val TIMEOUT_MS = 8000

    private val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    })

    private fun context(): SSLContext {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, trustAll, null)
        return ctx
    }

    suspend fun audit(
        host: String,
        port: Int,
        onLog: suspend (String) -> Unit
    ): List<Finding> = withContext(Dispatchers.IO) {
        val findings = mutableListOf<Finding>()
        onLog("TLS-Audit für $host:$port gestartet …")

        // 1) Protokoll-Support (null = am Client nicht testbar)
        for (proto in listOf("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")) {
            when (probeProtocol(host, port, proto)) {
                true -> {
                    onLog("$proto: angeboten")
                    if (proto == "TLSv1" || proto == "TLSv1.1") {
                        findings += finding(
                            host, "Veraltetes TLS-Protokoll aktiv", Severity.HIGH,
                            "Der Server akzeptiert $proto – veraltet und unsicher.",
                            "Protokoll $proto verhandelbar",
                            "TLS 1.0/1.1 deaktivieren, nur TLS 1.2+ erlauben."
                        )
                    }
                }
                false -> onLog("$proto: nicht unterstützt")
                null -> onLog("$proto: am Gerät nicht testbar (Client-Bibliothek)")
            }
        }

        // 2) Session + Cipher + Zertifikat
        val socket = openSession(host, port)
        if (socket != null) {
            socket.use { s ->
                val cipher = s.session.cipherSuite
                onLog("Verhandelt: ${s.session.protocol} / $cipher")
                findings += checkCipher(host, cipher)
                val leaf = runCatching { s.session.peerCertificates }.getOrNull()
                    ?.firstOrNull() as? X509Certificate
                if (leaf != null) {
                    findings += checkCert(host, leaf, s)
                } else {
                    onLog("Kein Zertifikat lesbar.")
                }
            }
        } else {
            onLog("TLS-Verbindung fehlgeschlagen – Audit abgebrochen.")
            return@withContext findings
        }

        // 3) HSTS (HTTP-Head, tolerantes TLS)
        runCatching {
            val conn = URL("https://$host:$port/").openConnection() as HttpsURLConnection
            try {
                conn.sslSocketFactory = context().socketFactory
                conn.hostnameVerifier = HostnameVerifier { _, _ -> true }
                conn.connectTimeout = TIMEOUT_MS
                conn.readTimeout = TIMEOUT_MS
                conn.instanceFollowRedirects = false
                val hasHsts = conn.headerFields.keys.any {
                    it.equals("Strict-Transport-Security", ignoreCase = true)
                }
                if (!hasHsts && conn.responseCode > 0) {
                    findings += finding(
                        host, "HSTS fehlt", Severity.LOW,
                        "Strict-Transport-Security ist auf dem HTTPS-Endpunkt nicht gesetzt.",
                        "Header fehlt",
                        "HSTS mit langer max-age setzen (inkl. preload, wenn sinnvoll)."
                    )
                }
            } finally {
                conn.disconnect()
            }
        }
        onLog("TLS-Audit abgeschlossen: ${findings.size} Feststellung(en).")
        findings
    }

    /** true = verhandelbar, false = abgelehnt, null = am Client nicht testbar. */
    private fun probeProtocol(host: String, port: Int, proto: String): Boolean? {
        val socket = runCatching {
            context().socketFactory.createSocket() as SSLSocket
        }.getOrNull() ?: return null
        return try {
            socket.soTimeout = TIMEOUT_MS
            socket.connect(InetSocketAddress(host, port), TIMEOUT_MS)
            if (proto !in socket.supportedProtocols) return null
            socket.enabledProtocols = arrayOf(proto)
            configureSni(socket, host)
            socket.startHandshake()
            true
        } catch (e: Exception) {
            false
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun openSession(host: String, port: Int): SSLSocket? {
        for (proto in listOf("TLSv1.3", "TLSv1.2")) {
            if (probeProtocol(host, port, proto) != true) continue
            return runCatching {
                val socket = context().socketFactory.createSocket() as SSLSocket
                socket.soTimeout = TIMEOUT_MS
                socket.connect(InetSocketAddress(host, port), TIMEOUT_MS)
                if (proto in socket.supportedProtocols) socket.enabledProtocols = arrayOf(proto)
                configureSni(socket, host)
                socket.startHandshake()
                socket
            }.getOrNull()
        }
        return null
    }

    private fun configureSni(socket: SSLSocket, host: String) {
        if (host.isBlank() || host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) return
        runCatching {
            val p = socket.sslParameters
            p.serverNames = listOf(SNIHostName(host))
            socket.sslParameters = p
        }
    }

    private fun checkCipher(host: String, cipher: String): List<Finding> {
        val out = mutableListOf<Finding>()
        val name = cipher.uppercase()
        when {
            name.contains("NULL") -> out += finding(
                host, "NULL-Cipher aktiv", Severity.CRITICAL,
                "Die verhandelte Cipher-Suite bietet keine Verschlüsselung.",
                cipher, "NULL-Cipher-Suiten deaktivieren."
            )
            name.contains("RC4") -> out += finding(
                host, "RC4-Cipher aktiv", Severity.HIGH,
                "RC4 gilt als gebrochen.", cipher, "RC4-Suiten deaktivieren."
            )
            name.contains("3DES") -> out += finding(
                host, "3DES-Cipher aktiv", Severity.MEDIUM,
                "3DES (Sweet32-Klasse) ist veraltet.", cipher, "3DES-Suiten deaktivieren."
            )
            name.contains("EXPORT") -> out += finding(
                host, "Export-Cipher aktiv", Severity.HIGH,
                "Stark abgeschwächte Export-Suite (FREAK/Logjam).",
                cipher, "Export-Suiten deaktivieren."
            )
            name.contains("ANON") -> out += finding(
                host, "Anonyme Cipher-Suite", Severity.HIGH,
                "TLS ohne Authentifizierung (MITM möglich).",
                cipher, "Anonyme Suiten deaktivieren."
            )
        }
        return out
    }

    private fun checkCert(host: String, cert: X509Certificate, socket: SSLSocket): List<Finding> {
        val out = mutableListOf<Finding>()
        val daysLeft = (cert.notAfter.time - System.currentTimeMillis()) / 86_400_000L
        when {
            daysLeft < 0 -> out += finding(
                host, "Zertifikat abgelaufen", Severity.CRITICAL,
                "Das Zertifikat ist seit ${-daysLeft} Tag(en) abgelaufen.",
                "notAfter: ${cert.notAfter}",
                "Zertifikat sofort erneuern."
            )
            daysLeft < 30 -> out += finding(
                host, "Zertifikat läuft bald ab", Severity.MEDIUM,
                "Das Zertifikat läuft in $daysLeft Tag(en) ab.",
                "notAfter: ${cert.notAfter}",
                "Erneuerung automatisieren (ACME)."
            )
        }
        val sig = cert.sigAlgName.uppercase()
        if (sig.contains("SHA1") || sig.contains("MD5")) {
            out += finding(
                host, "Schwache Zertifikat-Signatur", Severity.HIGH,
                "Signaturalgorithmus ${cert.sigAlgName} gilt als unsicher.",
                cert.sigAlgName,
                "Zertifikat mit SHA-256 oder besser neu ausstellen."
            )
        }
        val key = cert.publicKey
        if (key is java.security.interfaces.RSAPublicKey && key.modulus.bitLength() < 2048) {
            out += finding(
                host, "Schwacher RSA-Schlüssel", Severity.MEDIUM,
                "RSA-Schlüssellänge ${key.modulus.bitLength()} Bit ist zu kurz.",
                "RSA ${key.modulus.bitLength()} Bit",
                "Mindestens 2048 Bit (besser 3072/EC) verwenden."
            )
        }
        if (cert.subjectX500Principal == cert.issuerX500Principal) {
            out += finding(
                host, "Selbstsigniertes Zertifikat", Severity.HIGH,
                "Das Zertifikat ist selbstsigniert – Identität nicht durch CA bestätigt.",
                cert.subjectX500Principal.name,
                "Zertifikat einer anerkannten CA verwenden (z. B. Let's Encrypt)."
            )
        }
        val hostOk = runCatching {
            HttpsURLConnection.getDefaultHostnameVerifier().verify(host, socket.session)
        }.getOrDefault(true)
        if (!hostOk) {
            out += finding(
                host, "Hostname-Mismatch im Zertifikat", Severity.HIGH,
                "Das Zertifikat gilt nicht für $host.",
                cert.subjectX500Principal.name,
                "SAN/CN auf den korrekten Hostnamen ausstellen."
            )
        }
        return out
    }

    private fun finding(
        target: String, title: String, sev: Severity,
        desc: String, evidence: String, rec: String
    ) = Finding(
        id = UUID.randomUUID().toString(),
        target = target,
        title = title,
        severity = sev,
        description = desc,
        evidence = evidence,
        recommendation = rec,
        createdAt = System.currentTimeMillis()
    )
}
