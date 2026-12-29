# TRpriv — Konkurrenzanalyse (Top 10) & Differenzierung

**Stand:** v0.4.0 (107 Kern-Einträge Exploit-DB, KEV-Live-Import, 16 Kern-Module, 60 Tests)
**Quellen-Hinweis:** Analyse basiert auf Trainingswissen (Stand ~Anfang 2025). Keine Live-Recherche
in dieser Umgebung möglich (Sandbox offline) – Produkte können sich geändert haben.
Live-Daten (CVE/KEV) holt die App selbst über den KEV-Import nach.

**Positionierung TRpriv:** Autorisiertes Red-Team im Taschenformat – Engagement-Verwaltung,
Recon, Web-Härte-Prüfungen, Exploit-DB-Matching, Bot-Fleet, Reporting.
Ohne Root, ohne CLI-Zwang, mit Autorisierungs-Disziplin (nur GET/lesende Sonden,
Evidence statt Datenextraktion).

---

## 1. Die Top 10 im Detail

### 1) Termux + Pentest-Toolchain (nmap, sqlmap, Nikto, hashcat …)
| | |
|---|---|
| **Was** | Debian-artige Linux-Umgebung auf Android; beliebig installierbare Security-Tools |
| **Stärken** | Unbegrenzte Tool-Auswahl, Community, kostenlos, scriptbar, die De-facto-Plattform |
| **Schwächen** | Reines CLI, kein Engagement-Management, kein Report, keine Findings-Persistenz, hoher Einrichtungs-/Wissens-Aufwand, Reproduzierbarkeit hängt am Nutzer |
| **Überlappung** | Recon, Portscan, SQLi, Web-Sonden – alles, was TRpriv kann, ist hier manuell möglich |
| **Differenz TRpriv** | GUI + Compliance-Workflow (Autorisierung, Findings-Lifecycle, CVSS, Report) statt Handarbeit. TRpriv versteht sich als **Ergänzung**: nmap-Befehle werden exportiert, `-oN`-Output zurückimportiert |

### 2) Kali NetHunter (OffSec)
| | |
|---|---|
| **Was** | Volle Kali-Distribution auf Android (Chroot), 600+ Tools, HID-Angriffe, MAC-Spoofing |
| **Stärken** | Maximale Feuerkraft, Industry-Standard-Tools, ganzer Kali-Ökosystem-Zugang |
| **Schwächen** | Root/Custom-ROM nötig, nicht Store-tauglich, Zielgruppe Profis, kein Reporting/Compliance-Fokus, Wartung des Setups aufwendig |
| **Differenz TRpriv** | **No-Root** und Play-Store-fähig; Workflow statt Werkzeugkiste. NetHunter ersetzt einen pentest-laptop, TRpriv ersetzt das **Team drumherum** (Lead, Analyst, Reporter) |

### 3) zANTI (Zimperium)
| | |
|---|---|
| **Was** | Commercial Mobile-Pentest-Suite: Netzwerk-Karte, Schwachstellen-Scan, MITM, Session-Hijack |
| **Stärken** | Poliert, Netzwerk-Visualisierung, Report-Export, einst Marktführer Mobile-Pentest-App |
| **Schwächen** | Kommerzielle Lizenz, Produktstrategie wurde zu MDM/mDM-Produkten umgelenkt, MITM gegen Dritte ohne Autorisierungs-Governance |
| **Differenz TRpriv** | Bewusst **ohne** MITM/Session-Hijack (siehe Ethik unten), dafür Autorisierungs-Lock, Finding-Lifecycle, KEV-Feed. Kostenlos, aktiv entwickelt |

### 4) cSploit (dSploit-Nachfolger)
| | |
|---|---|
| **Was** | Kostenlose Android-Netzwerk-Pentest-App: Port-Scanner, Login-Cracker, MITM, Redirect |
| **Stärken** | Kostenlos, funktionsreich, einfach |
| **Schwächen** | Root zwingend, Projekt kaum gepflegt, kein Reporting, offensive Defaults |
| **Differenz TRpriv** | Aktiv gepflegt, No-Root, **Detektion statt Angriff** (Login-Cracker/MITM bewusst nicht) |

### 5) Burp Suite (PortSwigger) — **wichtigste Feature-Lücke**
| | |
|---|---|
| **Was** | Gold-Standard Web-App-Testing: Intercepting Proxy, Repeater, Intruder, Scanner, BAPP-Extensions |
| **Stärken** | Manuelle Testfreiheit über Proxy, Wiederholung/variierte Requests, extrem ausgereift, Marktdominanz |
| **Schwächen** | Desktop-Produkt (Mobil nur als Client), Pro-Lizenz teuer, kein Netzwerk-/Engagement-Workflow |
| **Überlappung** | Web-Sonden (Pfade, SQLi, XSS, CORS, Header) – TRpriv deckt ~30 % von Burps automatisierter Fläche ab |
| **Differenz TRpriv** | Mobil, offline, autorisiert. **Lücke:** kein Proxy/Repeater/Intruder → Roadmap-Phase 1 (HTTP-Repeater; Traffic-Proxy nur für eigene/autorisierte Geräte) |

### 6) sqlmap
| | |
|---|---|
| **Was** | Automatisierte SQLi-Exploitation: DBMS-Fingerprint, Datenextraktion, File-System/OS-Zugriff |
| **Stärken** | Bestes SQLi-Tool, enorme DBMS-Abdeckung, getunte Payload-Engines |
| **Schwächen** | CLI, destruktives Potenzial (Datenabfluss), in Engagement-Kontexten rechtlich heikel |
| **Differenz TRpriv** | **Bewusste Ethik-Grenze:** Detektion + Evidence (Marker, Differenz, Zeit), **keine Extraktion**. Report-tauglich für Auftraggeber ohne Datenpanne im Test |

### 7) Metasploit Framework
| | |
|---|---|
| **Was** | Exploitation-Framework: 2000+ Exploits, Payloads, Post-Exploitation |
| **Stärken** | Standard für Ausnutzungsbeweise, Module-Ökosystem |
| **Schwächen** | CLI/Desktop, hoher Legal-Aufwand pro Einsatz, kein Reporting |
| **Differenz TRpriv** | **Niemals** Payload-Ausführung – die Exploit-DB matched nur Signaturen und verlinkt Nachweise. TRpriv beantwortet „bin ich betroffen?“ statt „übernimm ich das System?“ |

### 8) Nessus / Greenbone OpenVAS
| | |
|---|---|
| **Was** | Professionelle Vulnerability-Scanner: 100k+ Plugins, authentifizierte Scans, Compliance-Reports |
| **Stärken** | Abdeckung, Plugin-Ökosystem, Credential-Scans, Zertifizierungen |
| **Schwächen** | Infrastruktur (Server/Agenten) nötig, Pro-Kosten, nicht mobil |
| **Überlappung** | Findings + CVSS + Reporting + Rescans |
| **Differenz TRpriv** | Mobil, sofort, KEV-Feed. **Lücke:** kein Plugin-Ökosystem → Roadmap: Nuclei-Template-Subset (community-gepflegte, GET-only-Checks) |

### 9) Mobile Security Framework (MobSF)
| | |
|---|---|
| **Was** | Statische/dynamische Analyse von Android/iOS-APKs (App-Innensicht, OWASP MASVS) |
| **Stärken** | Automatisierte App-Audits, Playground, breite Formate |
| **Schwächen** | Server-basiert, andere Disziplin (App-Pentest ≠ Netzwerk/Infra-Pentest) |
| **Differenz TRpriv** | **Keine Kern-Überlappung** – TRpriv testet Infrastruktur/Webauftritte, nicht App-Binaries. Abgrenzung dokumentieren; APK-Analyse als bewusst außen vor |

### 10) Pentest-as-a-Service (Cobalt.io, HackerOne PTaaS)
| | |
|---|---|
| **Was** | Gemanagte Pentests durch menschliche Red-Teams, SaaS-Plattform, Retests, Zertifikate |
| **Stärken** | Expertenqualität, Scope-Handling, Report-Qualität, Versicherungs-taugliche Nachweise |
| **Schwächen** | 5-stellige Budgets, Wochen Vorlauf, Black-Box beim Kunden |
| **Differenz TRpriv** | **Self-Service, sofort, kostenlos** – Continuous-Pentest statt Punkt-Pentest. Ehrlich: TRpriv ersetzt keinen Senior-Pentester, aber macht die repetitive Fläche autonom |

### Randbeobachtungen (keine Top-10)
- **Fing/NetX:** Consumer-Discovery ohne Pentest-Disziplin – TRpriv-Netzwerk-Scan ist strenger (Findings statt Pretty-UI)
- **Shodan/ZoomEye:** externes Internet-Scanning – anderer Rechtsrahmen, kein lokales Engagement
- **„Hackode“-artige Play-Store-Apps:** Spielzeug, kein ernsthafter Faktor

---

## 2. Differenz-Matrix

| Eigenschaft | TRpriv | Termux | NetHunter | zANTI | cSploit | Burp | sqlmap | Metasploit | Nessus | MobSF | PTaaS |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Auf Android, ohne Root | ✅ | ✅ | ❌ | ⚠️ | ❌ | ❌ | ⚠️ | ❌ | ❌ | ⚠️ | n/a |
| GUI/Workflow | ✅ | ❌ | ⚠️ | ✅ | ✅ | ✅ | ❌ | ⚠️ | ✅ | ✅ | ✅ |
| Engagement- + Autorisierungs-Verwaltung | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ⚠️ | ❌ | ✅ |
| Report-Generierung | ✅ (MD) | ❌ | ❌ | ✅ | ❌ | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ |
| CVSS pro Finding | ✅ | ❌ | ❌ | ❌ | ❌ | ⚠️ | ❌ | ❌ | ✅ | ❌ | ✅ |
| KEV-/Zero-Day-Feed | ✅ | ⚠️ | ⚠️ | ❌ | ❌ | ❌ | ❌ | ❌ | ⚠️ | ❌ | ❌ |
| Nur-Detektion (keine Ausnutzung) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ⚠️ | ✅ | ❌ |
| Verteilte Agents (Bot-Fleet) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ⚠️ | ✅ | ❌ | ❌ |
| Hardware-Schiene (BT/NFC) | ✅ | ⚠️ | ⚠️ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Intercepting Proxy/Repeater | ❌ | ⚠️ | ⚠️ | ✅* | ✅* | ✅ | n/a | n/a | n/a | n/a | n/a |
| Datenextraktion bei Injection | ❌ (bewusst) | ✅ | ✅ | ⚠️ | ⚠️ | ✅ | ✅ | ✅ | n/a | n/a | ✅ |
| Plugin-/Template-Ökosystem | ❌ | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ | ✅ | ⚠️ | n/a |
| Kosten | frei | frei | frei | $$$$ | frei | $$$ | frei | frei | $$$ | frei | $$$$ |

\* MITM-fähig – für TRpriv bewusst ausgeschlossen (Ethik).

## 3. Die 3 ehrlichen Hauptschwächen vs. Konkurrenz

1. **Kein Proxy/Repeater (Burp-Gap):** Manuelle Web-Tests einzelner Requests fehlen – die häufigste Disziplin in Web-Engagements.
2. **Kein Ökosystem:** Nessus/Nuclei/Metasploit leben von Community-Checks; TRpriv hat 107 Einträge + KEV. Template-Schnittstelle schließt das strukturell, nicht by-count.
3. **Kein Exploitations-Nachweis:** Für „wirklich ausnutzbar“-Aussagen (Versicherung/Audit) braucht es externe Tools – TRpriv beantwortet Präsenz/Betroffenheit, nicht Ausnutzbarkeit. **Diese Grenze ist Teil des Produkts.**

## 4. Die 3 Alleinstellungsmerkmale

1. **Autorisierungs-Disziplin als Produkt-Feature** (Lock, Rules of Engagement, Evidence-only) – keiner der Top-10 koppelt Scope an Ausführung.
2. **Alles-auf-einem-Gerät ohne Root und ohne Server** – von der Ziel-Discovery bis zum Report.
3. **Continuous statt Punkt:** Audit-Pipeline + periodische Rescans + KEV-Diff = Dauer-Beobachtung zum Nullkosten-Preis.

**Wichtig (Selbstkritik):** Der Authorization-Lock ist in der Dev-Phase derzeit global deaktiviert (`AuthorizationLock.ENABLED = false`) – vor jedem ernsthaften Einsatz/Release ist er zu reaktivieren (Roadmap 0.1).
