# TRpriv — Master-Roadmap

Abgeleitet aus der [Konkurrenzanalyse](COMPETITOR_ANALYSIS.md) (Top 10 + Differenz-Matrix).
Priorisierung: **S** = schließt größten Konkurrenz-Vorsprung ★★★ · **M** = hoher Spielwert ★★☆ · **N** = Nische ★☆☆.
Status: ✅ done · 🔶 partial · 🆕 neu.

**Aktueller Stand (v0.4.0):** 16 Kern-Module, 107 Exploit-DB-Einträge + KEV-Live-Import,
60 Tests, Audit-Pipeline/Auto-Rescans, CMS-/Tech-Fingerprint, Web-Härte-Check
(XSS/CORS/Cookies), SQLi-Heuristik, TLS-Audit, BT/NFC, Bot-Fleet, Markdown-Report.

---

## PHASE 0 — Release-Reife (vor jedem ernsthaften Einsatz)

| # | Feature | Status | Aufwand | Warum (Konkurrenz-Bezug) |
|---|---|---|---|---|
| 0.1 | **Authorization-Lock reaktivieren** | 🆕 | gering | Alleinstellungsmerkmal #1 ist currently abgeschaltet (ENABLED=false). Fehlschlag bei externer Nutzung = Reputations-/Rechtsrisiko |
| 0.2 | **Onboarding/Tutorial** (erste Kampagne in 3 Minuten) | 🆕 | gering | Fing/NetX-Apps gewinnen Nutzer durch Einstiegsfreundlichkeit |
| 0.3 | **Release-Build mit R8/Minify** | 🆕 | gering | APK-Größe (aktuell 10 MB debug ohne Shrink) – Store-Fitness |
| 0.4 | **Daten-Backup/Restore** (Kampagnen-Export/Import) | 🆕 | gering | Gerätewechsel ohne Datenverlust; PTaaS-Report-Portabilität |

## PHASE 1 — Web-Testing-Tiefe (Burp-Gap, wichtigste Lücke)

| # | Feature | Status | Aufwand | Beschreibung |
|---|---|---|---|---|
| 1.1 | **HTTP-Repeater** | 🆕 | mittel | Request-Editor (Methode/URL/Header/Body) + Response-Viewer mit Diff gegen Vorlage; GET/POST gegen autorisierte Ziele. Burps Kern ohne Proxy |
| 1.2 | **Nuclei-Template-Scanner (Subset)** | 🆕 | groß | GET-only-Templates (YAML) lokal parsen + ausführen; Community-Template-Ordner importierbar. Schließt das Ökosystem-Defizit strukturell (Nessus/Nuclei-Pattern) |
| 1.3 | **Traffic-Proxy (autorisiert)** | 🆕 | groß | Lokaler HTTP-Proxy via VPNService NUR für Geräte/Hosts im autorisierten Scope; Mitschnitt + Request-Bearbeitung im Engagement. Kein MITM gegen Dritte |
| 1.4 | **Header-/Host-Injection-Sonden** | 🆕 | gering | GET-only: Host-Header-Reflexion, X-Forwarded-For-Spoofing-Erkennung (Rate-Limit-Bypass-Nachweis), CRLF-Reflexions-Check |
| 1.5 | **GraphQL/OpenAPI-Audit-Vertiefung** | 🔶 | gering | Introspection-Ergebnis parsen, über-exponierte Mutationen als Findings (statt nur „erreichbar“) |

## PHASE 2 — Vulnerability-Intelligence (Nessus-Gap, KEV ausbauen)

| # | Feature | Status | Aufwand | Beschreibung |
|---|---|---|---|---|
| 2.1 | **KEV-Auto-Refresh + Diff** | 🆕 | gering | Beim App-Start/App-Offnen Feed prüfen (max 1×/Tag), Benachrichtigung bei neuen betroffenen Einträgen für bestehende Kampagnen |
| 2.2 | **NVD-CVSS-Auto-Lookup** | 🆕 | mittel | CVE im Finding → NVD-API-Abfrage (Score/Vector) im App-Kontext, Offline-Fallback auf lokalen Rechner |
| 2.3 | **Version-Betroffenheits-Felder** | 🆕 | mittel | Exploit-Entry um betroffene Versionen (Ranges) erweitern; CmsFingerprint-Versionen dagegen matchen („WordPress 5.3.2 IST betroffen“ statt nur „Eintrag passt grob“) |
| 2.4 | **Exploit-Referenz-Verlinkung** | 🆕 | gering | Zu jedem Match: PoC/Advisory-Link-Liste (nur Referenzen, keine Ausführung) |

## PHASE 3 — Reporting & Compliance (PTaaS-Gap)

| # | Feature | Status | Aufwand | Beschreibung |
|---|---|---|---|---|
| 3.1 | **PDF-Report-Export** | 🆕 | mittel | Executive Summary + Findings + Evidence-Anhang als teilbares PDF (Android-PdfDocument, kein externes Framewerk) |
| 3.2 | **Rescan-Diff-Report** | 🆕 | gering | Neuer/behobener/regredierter Stand pro Rescan; Fix-Rate-Trend-Grafik über Zeitachse |
| 3.3 | **Kampagnen-Dashboard** | 🆕 | gering | Severity-Verteilung, Top-Ziele, offenste Findings – eine Seite statt Klickpfade |
| 3.4 | **Compliance-Mapping** | 🆕 | mittel | Optionaler Zuordnungsschlüssel pro Finding (ISO 27001-Controls, BSI IT-Grundschutz-Module) – Reporting für Auditoren |

## PHASE 4 — Recon-Ausbau (Termux-Parität erhöhen)

| # | Feature | Status | Aufwand | Beschreibung |
|---|---|---|---|---|
| 4.1 | **DNS-Recon** | 🆕 | mittel | Subdomain-Wortliste lokal auflösen, TXT/MX/NS-Records (eigener Mini-DNS-Client über UDP 53), Zone-Transfer-Test (Evidence, AXFR-Versuch protokolliert) |
| 4.2 | **WHOIS/RDAP-Lookup** | 🆕 | gering | Domain-Kontext (Registrar, Ablauf) in Engagement-Report; RDAP bevorzugt |
| 4.3 | **Banner-Historie je Ziel** | 🆕 | mittel | Versions-Sprünge zwischen Scans sichtbar machen (Server-Upgrades = Nachweis Wirksamkeit) |
| 4.4 | **IPv6-Support** | 🆕 | mittel | Scanner + Discovery auf AAAA/IPv6-Subnets |

## PHASE 5 — Team & Automatisierung (Bot-Fleet ausbauen)

| # | Feature | Status | Aufwand | Beschreibung |
|---|---|---|---|---|
| 5.1 | **Agent-Task-Typen erweitern** | 🆕 | mittel | Agent führt TLS-/Web-/CMS-Sonden delegiert aus (aktuell nur Basis-Scan) – Verteilte Voll-Audits |
| 5.2 | **Geplante Audits + Benachrichtigung** | 🔶 | gering | WorkManager-Rescan um Completion-Benachrichtigung (Kanal „Audit fertig“) erweitern |
| 5.3 | **Kampagnen-Templates** | 🆕 | gering | Typ-Audit-Vorlagen (Web-App, Netz-Infra, BT-Check) mit vordefinierten Sonden-Sets |
| 5.4 | **Kampagnen-Gruppen-Report** | 🆕 | mittel | Mehrere Engagements eines Kunden in einen konsolidierten Quartals-Report |

## PHASE 6 — Hardware-Schiene (BT/NFC vertiefen)

| # | Feature | Status | Aufwand | Beschreibung |
|---|---|---|---|---|
| 6.1 | **BLE-GATT-Profilschau** | 🆕 | mittel | Services/Characteristics lesender Scan + exponierte sensiblen Characteristics (ohne Schreibzugriff) als Findings |
| 6.2 | **NFC: weitere Tag-Typen** | 🆕 | gering | NTAG/MIFARE-Details (Version, Counter), Amiibo-artige OEM-Copy-Hinweise |
| 6.3 | **BT-Geräte-Historie** | 🆕 | gering | Wiederkehrende MACs über Sessions tracken (Anwesenheits-Verlauf im Engagement) |

---

## WAS NIE IMPLEMENTIERT WIRD (produkt-definierende Grenzen)

| Feature | Grund |
|---|---|
| Payload-Ausführung (Metasploit-artig) | Produktkern: Detektion + Evidence. Ausnutzung gehört in dedizierte Tools unter expliziter Einwilligung |
| SQLi-Datenextraktion | DSGVO/Vertragsrecht: Test darf keine Datenpanne erzeugen – Marker/Differenz/Zeit reicht als Nachweis |
| MITM/Session-Hijack gegen Dritte (zANTI/cSploit-Features) | Ohne Autorisierung des Geräteeigentümers unzulässig; Proxy (1.3) nur für Scope-Geräte |
| WPA-Handshake-Capture/Monitor-Mode | Root + Rechtslage (§202c StGB-nahe); WLAN-Audit bleibt passiv (BSSID/Verschlüsselung/Findings) |
| Mobilfunk-Protokoll-Attacken (SS7/IMS) | Angriff auf Netzinfrastruktur Dritter – niemals autorisierbar im Engagement-Scope |
| DoS/Stress-Module | Verfügbarkeitsangriffe schaden dem Auftraggeberbetrieb |
| APK/App-Binär-Analyse (MobSF-Domäne) | Andere Disziplin; Fokus bleibt Infrastruktur/Web/Netz |

---

## STATISTIK & UMSETZUNGS-REIHENFOLGE

| Metrik | Wert |
|---|---|
| Features gesamt | 27 🆕 + 2 🔶 |
| Phasen | 0–6 |
| Größter Hebel | 1.1 Repeater + 1.2 Nuclei-Templates (Burp/Nessus-Gap) |

**Empfohlene nächsten Batches:**

| Batch | Inhalt | Warum zuerst |
|---|---|---|
| **R1** | 0.1 Lock + 0.4 Backup + 0.3 Release-Build | Pflicht vor jedem externen Einsatz |
| **R2** | 1.1 HTTP-Repeater + 1.4 Header-Sonden | Häufigste Disziplin, klarer Nutzen, Testserver-tauglich |
| **R3** | 2.1 KEV-Auto-Refresh + 2.3 Version-Betroffenheit | Verwertet die bestehende DB voll |
| **R4** | 3.2 Rescan-Diff + 3.3 Dashboard | Sichtbarer Nutzen für Auftraggeber |
| **R5** | 1.2 Nuclei-Subset (Start: 25 Built-in-Templates) | Ökosystem-Hebel, größter Einzelaufwand |
| **R6** | 4.1 DNS-Recon + 4.2 RDAP | Recon-Runde schließen |
