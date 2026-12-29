# TRpriv

**TRpriv** ist eine native Android-App (Kotlin/Jetpack Compose), die ein komplettes Red-Team im IT-Sicherheitsbereich ersetzt: Engagement-Verwaltung, autorisierte Recon (Portscan, Banner-Grab, HTTP-Fingerprinting), automatische Finding-Analyse, Exploit-DB-Matching, verteilte Bot-Fleet, SQLi-Detektion und Report-Generierung – alles auf einem Gerät, ohne externes Team.

**CI:** Jeder Push auf `main` kompiliert automatisch (GitHub Actions) – Debug- und Release-APK liegen als Artifacts bereit.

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
| **SqlInjectionTester** | heuristische Detektion: fehler-/booles-/zeitbasiert – Evidence statt Datenextraktion |
| **Exploit-DB** | lokale CVE-Datenbank (24 Einträge: regreSSHion, Heartbleed, vsftpd-Backdoor, …) mit automatischem Banner-Matching |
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

## Bedienung (Kurzfassung)

1. Engagement anlegen (`+`) – Name, Auftraggeber, Ziele (Host + Ports), **Autorisierung** (Freigabe-Name, Referenz, Gültigkeitszeitraum)
2. Im Detail-Screen **Recon starten** – live Log, offene Ports, HTTP-Fingerprint, automatisch abgeleitete Feststellungen + passende Exploits (DB-Match)
3. **Tools** (Top-Bar) – WLAN, Netzwerk, nmap, SQLi, TLS-Audit, Web-Sonden, Exploit-DB, Bot-Fleet; Findings jeweils in ein Engagement speichern
4. **Bot-Fleet**: Agent-Server starten → Agent-Script auf autorisierten Host kopieren → Tasks zuweisen → Ergebnisse ins Engagement übernehmen
5. **Report erzeugen** – Markdown-Report mit Fix-Rate, CVSS-Angaben und Lifecycle-Status; ansehen & teilen (Status → „Berichtet“)

## Build

**Lokal (Termux):**

```bash
cd ~/projects/TRpriv
export ANDROID_HOME=$HOME/android-sdk   # falls Gradle das SDK nicht findet
./gradlew assembleDebug --console=plain
# APK: app/build/outputs/apk/debug/app-debug.apk
```

**CI (GitHub Actions):** bei jedem Push auf `main` – Debug- und Release-APK als Artifacts (`.github/workflows/build.yml`).

## Architektur

```
app/src/main/java/de/trpriv/app/
├── MainActivity.kt          # Einstieg, Compose + ViewModel
├── AppViewModel.kt          # Zustand: Kampagnen, Scan-Session, Fleet, Merges, Authorization-Prüfung
├── data/                    # Modelle (kotlinx.serialization) + JSON-Store
│   ├── Models.kt            # Campaign, Authorization, Target, ScanResult, Finding
│   └── CampaignStore.kt     # Datei-basierte Persistenz (filesDir/campaigns.json)
├── core/
│   ├── recon/               # PortScanner, BannerGrab, HttpFingerprinter, ReconEngine, FindingAnalyzer
│   ├── nmap/                # NmapCommandBuilder, NmapOutputParser
│   ├── sqli/SqlInjectionTester.kt
│   ├── tls/TlsAuditor.kt
│   ├── web/DirectoryProbe.kt
│   ├── report/Cvss31.kt
│   ├── exploits/ExploitDb.kt + assets/exploits.json
│   ├── fleet/               # FleetController (HTTP-Agent-Server), AgentScriptGenerator
│   ├── wifi/WifiScanner.kt
│   ├── net/NetworkScanner.kt
│   └── report/ReportGenerator.kt
└── ui/                      # Screens: Liste, Editor, Detail (Scan/nmap/Exploits), Report,
                             # Tools-Hub, WLAN, Netzwerk, SQLi, Exploit-DB, Fleet
```

## Rechtliches

TRpriv ist ein **Dual-Use-Werkzeug für autorisierte Sicherheitstests**. Aktive Maßnahmen (Portscans, Fingerprinting, SQLi-Proben) werden ausschließlich gegen Ziele ausgeführt, für die eine dokumentierte Freigabe im Engagement hinterlegt ist (Authorization-Lock). Der Python-Agent läuft transparent im Vordergrund, ohne Persistenz oder Tarnung – ausschließlich für Hosts mit schriftlicher Autorisierung. Jede Nutzung ohne schriftliche Autorisierung des Zielsystem-Betreibers ist unzulässig – siehe `LICENSE`.
