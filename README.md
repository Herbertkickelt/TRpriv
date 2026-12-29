# TRpriv

**TRpriv** ist eine native Android-App (Kotlin/Jetpack Compose), die ein komplettes Red-Team im IT-Sicherheitsbereich ersetzt: Engagement-Verwaltung, autorisierte Recon (Portscan, Banner-Grab, HTTP-Fingerprinting), automatische Finding-Analyse und Report-Generierung – alles auf einem Gerät, ohne externes Team.

## Module (Phase 1)

| Modul | Funktion | ersetzt Team-Rolle |
|---|---|---|
| **CampaignManager** | Engagements verwalten: Mandant, Scope (Ziele/Ports), Rules of Engagement | Engagement-Lead |
| **Authorization-Lock** | aktive Scans nur mit dokumentierter, zeitlich gültiger Freigabe | Legal/Rules-of-Engagement |
| **ReconEngine** | TCP-Portscan (Coroutines), Banner-Grab, HTTP-Fingerprint | Recon-Spezialist |
| **FindingAnalyzer** | leitet Feststellungen ab: exponierte Dienste, Versions-Leak, fehlende Security-Header | Analyst |
| **ReportGenerator** | Markdown-Report: Executive Summary, Findings nach Schweregrad, Evidence, Empfehlungen | Report-Autor |

## Bedienung (Kurzfassung)

1. Engagement anlegen (`+`) – Name, Auftraggeber, Ziele (Host + Ports), **Autorisierung** (Freigabe-Name, Referenz, Gültigkeitszeitraum)
2. Im Detail-Screen **Recon starten** – live Log, offene Ports, HTTP-Fingerprint, automatisch abgeleitete Feststellungen
3. **Report erzeugen** – Markdown-Report ansehen & teilen (Status → „Berichtet")

## Build (Termux)

```bash
cd ~/projects/TRpriv
export ANDROID_HOME=$HOME/android-sdk   # falls Gradle das SDK nicht findet
./gradlew assembleDebug --console=plain
# APK: app/build/outputs/apk/debug/app-debug.apk
```

## Architektur

```
app/src/main/java/de/trpriv/app/
├── MainActivity.kt          # Einstieg, Compose + ViewModel
├── AppViewModel.kt          # Zustand: Kampagnen, Scan-Session, Autorisierungs-Prüfung
├── data/                    # Modelle (kotlinx.serialization) + JSON-Store
│   ├── Models.kt            # Campaign, Authorization, Target, ScanResult, Finding
│   └── CampaignStore.kt     # Datei-basierte Persistenz (filesDir/campaigns.json)
├── core/
│   ├── recon/               # PortScanner, BannerGrab, HttpFingerprinter,
│   │                        # ReconEngine (Orchestrierung), FindingAnalyzer
│   └── report/ReportGenerator.kt
└── ui/                      # Compose Screens: Liste, Editor, Detail (Scan), Report
```

## Rechtliches

TRpriv ist ein **Dual-Use-Werkzeug für autorisierte Sicherheitstests**. Aktive Maßnahmen (Portscans, Fingerprinting) werden ausschließlich gegen Ziele ausgeführt, für die eine dokumentierte Freigabe im Engagement hinterlegt ist (Authorization-Lock). Jede Nutzung ohne schriftliche Autorisierung des Zielsystem-Betreibers ist unzulässig – siehe `LICENSE`.
