# TRpriv

**TRpriv** ist eine native Android-App (Kotlin/Jetpack Compose), die ein komplettes Red-Team im IT-Sicherheitsbereich ersetzt: Engagement-Verwaltung, autorisierte Recon (Portscan, Banner-Grab, HTTP-Fingerprinting), automatische Finding-Analyse, Exploit-DB-Matching, verteilte Bot-Fleet, SQLi-Detektion, Web-Härte-Prüfungen (XSS-Reflexion, CORS, Cookie-Flags) und Report-Generierung – alles auf einem Gerät, ohne externes Team.

**CI:** Jeder Push auf `main` kompiliert automatisch (GitHub Actions) – Debug- und Release-APK liegen als Artifacts bereit.

**Dokumentation:** [Konkurrenzanalyse (Top 10)](docs/COMPETITOR_ANALYSIS.md) · [Master-Roadmap](docs/MASTER_ROADMAP.md)

## Module

### Phase 1 – Basis (v0.1.0)

| Modul | Funktion | ersetzt Team-Rolle |
|---|---|---|
| **CampaignManager** | Engagements verwalten: Mandant, Scope (Ziele/Ports), Rules of Engagement | Engagement-Lead |
| **Authorization-Lock** | aktive Scans nur mit dokumentierter, zeitlich gültiger Freigabe | Legal/Rules-of-Engagement |
| **ReconEngine** | TCP-Portscan (Coroutines), Banner-Grab, HTTP-Fingerprint | Recon-Spezialist |
| **FindingAnalyzer** | leitet Feststellungen ab: exponierte Dienste, Versions-Leak, fehlende Security-Header | Analyst |
| **ReportGenerator** | Markdown-Report: Executive Summary, Findings nach Schweregrad, Evidence, Empfehlungen | Report-Autor |

### Phase 2 – Tools & Fleet (v0.2.0)

| Modul | Funktion |
|---|---|
| **nmap-Integration** | Befehl pro Ziel erzeugen (Copy → Termux), `-oN`-Output einlesen → strukturierte ScanResults + Findings |
| **SqlInjectionTester** | heuristische Detektion: fehler-/booles-/zeitbasiert (String- und numerische Booles-Variante) mit MariaDB/PDO/Hibernate/H2-Kennung – Evidence statt Datenextraktion |
| **Exploit-DB** | lokale CVE-Datenbank (107 Kern-Einträge bis 2025: regreSSHion, Heartbleed, vsftpd-Backdoor, Ivanti, XZ-Backdoor …) mit automatischem Banner-Matching |
| **Bot-Fleet** | HTTP-Agent-Server in der App (token-geschützt), Python-Agent-Script für autorisierte Hosts, Task-Queue, Ergebnisse → Engagement-Merge |
| **WLAN-Scan** | Umgebungsscan: Netze, Verschlüsselung (WEP/offen/TKIP → Findings), Kanal, Signal |
| **Netzwerk-Scan** | LAN-Discovery: ARP-Cache + Subnet-Portprobe, Hosts mit MAC/Ports, ADB/Telnet/SMB-Befunde |

### Phase 3 – Quick Wins (v0.3.0)

| Modul | Funktion |
|---|---|
| **TlsAuditor** | Protokollversionen (TLS 1.0–1.3), Cipher (NULL/RC4/3DES/Export/anon), Zertifikat (Ablauf, Self-Signed, Hostname-Mismatch, schwache Signatur, kurzer RSA-Schlüssel), HSTS |
| **Web-Sonden** | GET-only: robots.txt-Analyse + 43 Pfade Wortliste (.git, .env, Backups, Admin-Flächen, Actuator …) mit Soft-404-Erkennung, Directory-Listing-Check |
| **Finding-Lifecycle** | OFFEN → BEHOBEN → VERIFIZIERT pro Finding (antippbarer Status-Chip) |
| **CVSS 3.1** | vollständiger Base-Score-Rechner mit Vector-String pro Finding; Severity-Ableitung aus Score |
| **Exploit-DB-Import** | Einträge per URL nachladen (validiert, per ID mit Bestand verschmolzen, in filesDir persistiert) |

### Phase 4 – Web-Härte & Automatisierung (v0.4.0)

| Modul | Funktion |
|---|---|
| **Audit-Pipeline / Auto-Audit** | eine Pipeline pro Ziel: Recon → aktive Vuln-Sonden → TLS-Audit → Web-Sonden → SQLi-/XSS-Prüfung (GET-Parameter, plus Auto-Kandidaten ?id=1/?q=1 auf Web-Roots) → CORS-/Cookie-Audit → Finding-Merge mit Persistenz; gleicher Ablauf für manuellen Scan, Auto-Audit und Rescan |
| **Periodische Rescans** | WorkManager-Periodik pro Engagement (`autoRescanHours`) – läuft die volle Audit-Pipeline im Hintergrund und persistiert neue Findings |
| **Vuln-Sonden** | aktive, rein lesende Prüfungen auf offenen Ports: prüft live, ob bekannte, häufig ausgenutzte Lücken tatsächlich erreichbar sind (keine Exploit-Payloads, kein Datenabfluss) |
| **Ziel-Findung ohne IP** | nmap Host-Discovery (Befehl für Termux + `-sn`-Output-Parsing) plus passive crt.sh-Zertifikatstransparenz: Hostnamen einer Domain sammeln und zu IPs auflösen |
| **Selbsttest-Server** | absichtlich verwundbarer HTTP-Server auf 127.0.0.1 (SQLi-, XSS- und XSS-encoded-Sonden, CORS-/Cookie-Routen, CMS-Fingerprint-Routen, Banner-Matching) – verifiziert die Web-Detektoren (SQLi, XSS, CMS-Fingerprint, Pfad-/Vuln-Sonden) am eigenen Gerät; CORS-/Cookie-Audit per Unit-Test |
| **Bluetooth Pen-Test** | klassische Discovery + BLE-Scan: Name, MAC, RSSI, Geräteklassifizierung, Service-UUIDs |
| **BT-Exploit-DB** | Bluetooth-Exploit-Muster (BlueBorne, BlueFrag, KNOB, BIAS …) gegen die Signatur gefundener Geräte |
| **BT-Geräte-Aktionsmenü** | gefundene Geräte antippbar → Aktions-Sheet mit Exploit-DB-Treffern (einzeln/alle als Findings speichern), Schwachstellen-Detail (decodierte Geräteklasse Major/Minor, Service-UUID-Namen, Empfangsstärke) sowie MAC kopieren und Gerätedaten teilen |
| **BT-Overtake-Probe (Auto-Overtake)** | reine Autorisierungs-Prüfung: testet pro Classic-Dienst (SPP, OBEX Push/FTP, HSP, HFP, A2DP) bzw. BLE-GATT, ob Verbindungen **ohne Pairing** angenommen werden – nur Erreichbarkeit + Evidence, KEINE Datenübertragung; offener Dienst → HIGH-Finding, offener GATT → MEDIUM-Finding, abgelehnt/Timeout nur Log |
| **BT-Zielgeräte-Liste** | Geräte mit Alias/Notiz persistiert (filesDir/bt_devices.json, Merge nach MAC – Scan-Daten aktualisieren, Nutzerdaten bleiben); gespeicherte Geräte erneut gegen die Exploit-DB prüfen, bearbeiten, löschen, Liste als Text exportieren/teilen |
| **NFC** | Tags erfassen (UID, Tech-Liste, NDEF-Text) und datenseitig imitieren (HCE, Emulations-Store) |
| **XSS-Reflexionstest** | GET-only: eindeutiger harmloser Marker pro Parameter (nie ausführbarer Payload); Kontext-Analyse der Reflektion (JS → CRITICAL, Attribut → HIGH, Text → MEDIUM); HTML-Encoding wird erkannt und nicht als Finding gewertet |
| **CORS- & Cookie-Audit** | GET mit Proben-Origin: Wildcard/Origin-Reflexion/`null` als ACAO (mit `Credentials: true` eine Stufe härter, max. CRITICAL) plus Set-Cookie-Flags (HttpOnly/Secure/SameSite) aus derselben Antwort, Cookie-Wert anonymisiert |
| **CMS-/Tech-Fingerprint** | GET-only: Meta-Generator, X-Powered-By, Session-Cookie-Signaturen + Versionssonden (readme.html, manifest.xml, CHANGELOG.txt) – Versionsextraktion mit Exploit-DB-Matching |
| **Exploit-DB-Aktualisierung** | statisch +7 Einträge 2024/25 (Ivanti-21887, XZ-Backdoor, CrushFTP, ScreenConnect, Consul/etcd/ClickHouse-Exposure) plus KEV-Live-Import für den aktuellen Stand
| **KEV-Import (Zero-Day-Feed)** | CISA-Katalog aktiv ausgenutzter Schwachstellen live importieren (Ransomware-Kennzeichnung, exploitedSince-Badge, KEV-Filter) |

## Bedienung (Kurzfassung)

1. Engagement anlegen (`+`) – Name, Auftraggeber, Ziele (Host + Ports), **Autorisierung** (Freigabe-Name, Referenz, Gültigkeitszeitraum)
2. Im Detail-Screen **Recon starten** – live Log, offene Ports, HTTP-Fingerprint, automatisch abgeleitete Feststellungen + passende Exploits (DB-Match)
3. **Tools** (Top-Bar) – WLAN, Netzwerk, nmap, SQLi, TLS-Audit, Web-Sonden, **Web-Härte-Check** (XSS-Reflexion, CORS, Cookie-Flags, Tech-/CMS-Fingerprint), Exploit-DB (inkl. KEV-Import der CISA-Zero-Days), Bot-Fleet, Bluetooth, NFC; Findings jeweils in ein Engagement speichern
4. **Bot-Fleet**: Agent-Server starten → Agent-Script auf autorisierten Hosts kopieren → Tasks zuweisen → Ergebnisse ins Engagement übernehmen
5. **Selbsttest & Automation** – «Selbsttest» startet den verwundbaren Localhost-Server und auditiert ihn komplett (verifiziert die Web-Detektoren SQLi, XSS, CMS-Fingerprint, Pfad-/Vuln-Sonden am eigenen Gerät); pro Engagement periodische Rescans aktivierbar
6. **Report erzeugen** – Markdown-Report mit Fix-Rate, CVSS-Angaben und Lifecycle-Status; ansehen & teilen (Status → „Berichtet“)

## Build

**Lokal (Termux):**

```bash
cd ~/projects/TRpriv
export ANDROID_HOME=$HOME/android-sdk   # falls Gradle das SDK nicht findet
./gradlew assembleDebug --console=plain
# APK: app/build/outputs/apk/debug/app-debug.apk

# Release-APK mit R8-Minify/Resource-Shrink (signiert mit dem Debug-Keystore –
# für lokale Tests; Produktions-Signierung separat konfigurieren):
./gradlew assembleRelease --console=plain
# APK: app/build/outputs/apk/release/app-release.apk
```

**CI (GitHub Actions):** bei jedem Push auf `main` – Debug- und Release-APK als Artifacts (`.github/workflows/build.yml`).

## Architektur

```
app/src/main/java/de/trpriv/app/
├── MainActivity.kt          # Einstieg, Compose + ViewModel
├── AppViewModel.kt          # Zustand: Kampagnen, Scan-Session, Fleet, Merges, Authorization-Prüfung
├── data/                    # Modelle (kotlinx.serialization) + JSON-Store
│   ├── Models.kt            # Campaign, Authorization, Target, ScanResult, Finding
│   ├── NfcTagStore.kt       # Datei-basierte Persistenz erfasster NFC-Tags
│   ├── BtDeviceStore.kt     # Zielgeräte-Liste des BT-Pen-Tests (filesDir/bt_devices.json)
│   └── CampaignStore.kt     # Datei-basierte Persistenz (filesDir/campaigns.json)
├── core/
│   ├── recon/               # PortScanner, BannerGrab, HttpFingerprinter, ReconEngine, FindingAnalyzer
│   ├── nmap/                # NmapCommandBuilder, NmapOutputParser
│   ├── sqli/SqlInjectionTester.kt
│   ├── tls/TlsAuditor.kt
│   ├── web/                 # DirectoryProbe, XssReflectionTester, CorsAuditor, CmsFingerprinter
│   ├── vuln/VulnProbe.kt
│   ├── discovery/TargetDiscovery.kt
│   ├── automation/          # AuditPipeline (Auto-Audit), RescanWorker (periodische Rescans)
│   ├── selftest/LocalTestServer.kt
│   ├── bt/                  # BluetoothScanSession, BtExploitDb, BtServiceProbe (Overtake-Autorisierungstest)
│   ├── nfc/                 # NfcReader, NfcHceService, NfcEmulationStore
│   ├── report/Cvss31.kt
│   ├── exploits/ExploitDb.kt + assets/exploits.json
│   ├── fleet/               # FleetController (HTTP-Agent-Server), AgentScriptGenerator
│   ├── wifi/WifiScanner.kt
│   ├── net/NetworkScanner.kt
│   └── report/ReportGenerator.kt
└── ui/                      # Screens: Liste, Editor, Detail (Scan/nmap/Exploits/Zielfindung), Report,
                             # Tools-Hub, WLAN, Netzwerk, SQLi, TLS, Web-Sonden, Web-Härte, Exploit-DB,
                             # Fleet, Bluetooth, NFC
```

## Rechtliches

TRpriv ist ein **Dual-Use-Werkzeug für autorisierte Sicherheitstests**. Aktive Maßnahmen (Portscans, Fingerprinting, SQLi-Proben) werden ausschließlich gegen Ziele ausgeführt, für die eine dokumentierte Freigabe im Engagement hinterlegt ist (Authorization-Lock). Der Python-Agent läuft transparent im Vordergrund, ohne Persistenz oder Tarnung – ausschließlich für Hosts mit schriftlicher Autorisierung. Jede Nutzung ohne schriftliche Autorisierung des Zielsystem-Betreibers ist unzulässig – siehe `LICENSE`.
