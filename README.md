# Kreditoren Hotel AG

Browser-Tool zur Verwaltung offener Kreditoren und Erstellung von Zahlungsplänen für die **Amanthos Hotel AG**.

**Live:** https://kaitoweingart-maker.github.io/kreditoren-hotel-ag/

## Sicherheit

- Alle Daten werden **AES-GCM-verschlüsselt** im Browser-`localStorage` gespeichert.
- Der Schlüssel wird via **PBKDF2-SHA256 (150'000 Iterationen)** aus dem PIN abgeleitet.
- Kein Backend, kein Sync — Daten verlassen das Gerät nicht.
- 5 falsche PIN-Eingaben → **Datenbank wird gelöscht** (Detonate-Modus).

## Erst-Setup

PIN wird **nicht** im Browser gesetzt, sondern via Terminal-Skript. Damit landet der PIN nirgends im Repo.

```sh
read -s -p 'PIN: ' P; echo; printf '%s' "$P" | node bootstrap-pin.js
```

Das erzeugt `pin-bootstrap.js` mit Salt + AES-GCM-verschlüsselter Magic-Phrase. Der PIN selbst ist in der Datei nicht enthalten.

Beim ersten Aufruf im Browser werden Salt + Magic ins localStorage geseedet — danach reicht der PIN zum Entsperren.

## Features

### Dashboard
KPIs: Offen / Geplant / Bezahlt / Überfällig / Fällig ≤ 7 Tage. Verteilung nach Kostenstelle. Liste der nächsten Fälligkeiten.

### Kreditoren
Tabellarische Ansicht mit Filter (Status, Kostenstelle, Suche). Erfassung pro Position: Lieferant, RG-Nr, RG-Datum, Fälligkeit, Betrag CHF, KST (1/2/3/9), IBAN, Status, geplantes Zahldatum, Bemerkung.

### Zahlungsplan
Gruppierung offener + geplanter Positionen nach Kalenderwoche (basierend auf geplantem Zahldatum, sonst Fälligkeit). Schnellaktionen: Einplanen, als bezahlt markieren.

### Daten
- CSV-Import (Semikolon oder Komma; deutsche/englische Header werden gemappt).
- CSV-Export aller Positionen.
- Verschlüsseltes JSON-Backup (kann via "PIN vergessen"-Dialog wieder eingespielt werden).

### Kostenstellen-Mapping
- **KST 1** — prizeotel Affoltern
- **KST 2** — Chalet Swiss (Interlaken)
- **KST 3** — Mulin (Brigels)
- **KST 9** — diverse

## Backup-Empfehlung

Vor jedem Browser-Cache-Clear, Geräte-Wechsel oder PIN-Wechsel: **Daten → Verschlüsseltes Backup (JSON)** herunterladen und ausserhalb des Browsers speichern (Downloads / iCloud / externes Laufwerk).

## Tech

Vanilla JS, kein Build-Step, keine Dependencies. Web Crypto API (`crypto.subtle`). Funktioniert offline nach dem ersten Laden.
