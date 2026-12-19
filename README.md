# LinkVault

### Deine Lesezeichen, verschlüsselt auf deinem eigenen Server.

Eine Lesezeichen-Verwaltung zum Selbsthosten in **reinem PHP**, installiert mit einer einzigen Datei. Keine Datenbank, keine Abhängigkeiten, kein Build-Schritt, keine Abrufe bei fremden Servern. Die Lesezeichen jedes Benutzers liegen mit AES-256-GCM verschlüsselt auf dem Server, und der Schlüssel dazu ist mit dem Passwort dieses Benutzers geschützt.

`linkvault-install.php` hochladen, im Browser öffnen, erstes Konto anlegen. Das ist die ganze Installation.

**English version: [README.en.md](README.en.md)**

**[🌐 Webseite](https://tech.burnersen.de/tools/linkvault/)** · <sub>🇬🇧 In English: [tech.burnersen.de/en/tools/linkvault-en](https://tech.burnersen.de/en/tools/linkvault-en/)</sub>

![LinkVault mit Beispieleinträgen](docs/screenshot.png)

*Beispieldaten, erfunden für den Screenshot.*

> ⚠️ **Vorher lesen:** LinkVault ist kostenlose Hobby-Software ohne jede Gewähr, die Nutzung erfolgt auf eigene Gefahr. Leg regelmäßig eigene `.lvbak`-Sicherungen an und bewahre den Wiederherstellungscode gut auf. Mehr im Haftungsausschluss am Ende.


## Voraussetzungen

- PHP 7.4 oder neuer (empfohlen 8.x) mit der Erweiterung `openssl`
- Ein Webserver mit PHP (Apache läuft ohne Zutun, Nginx braucht eine zusätzliche Regel, siehe unten)
- **HTTPS.** Ohne HTTPS geht dein Passwort im Klartext durchs Netz, und alles Weitere hier ist hinfällig.
- Optional: `sodium` (verschlossenes Anmelde-Protokoll), `curl` (Titel abrufen, Links prüfen), `dom` (Lesezeichen-Import), `mbstring`, `intl`

## Installation

1. Aus dem [neuesten Release](../../releases/latest) die Datei `linkvault-install.php` herunterladen und in ein Verzeichnis auf deinem Webserver kopieren.
2. PHP muss in dieses Verzeichnis schreiben dürfen (es legt dort `index.php`, den Ordner `app/` und später `data/` an).
3. `linkvault-install.php` **sofort** im Browser aufrufen und auf „Jetzt installieren“ klicken. Die Datei packt das Programm aus, löscht sich selbst und leitet weiter. Dort das erste Konto anlegen. Dieses Konto ist der Administrator.
4. Prüfen, dass `data/` von außen nicht erreichbar ist (siehe „Den Datenordner schützen“).
5. Unter *Werkzeuge → Konto & Sicherheit* einen Wiederherstellungscode anlegen und die Zwei-Faktor-Anmeldung einschalten.

> Wer ein frisch hochgeladenes, noch nicht eingerichtetes LinkVault als Erster aufruft, wird Administrator. Schritt 3 also direkt nach dem Hochladen erledigen.

**Lieber von Hand?** Im Release liegt auch `linkvault-<Version>.zip`. Entpacken und den Inhalt des Ordners `linkvault/` hochladen, also `index.php` **und** den Ordner `app/`. Wer das Repository klont, braucht genau diese beiden.

### Aufbau

```
index.php      Einstieg und Einstellungen
app/lib/       Funktionen (Speicher, Konten, Verschlüsselung, Anmeldung, Abrufe, Import, Oberfläche)
app/routes/    Schrift, Icon, Manifest, Favicons und alle JSON-Aktionen
app/views/     Anmeldeseite und Hauptseite (HTML, CSS, JavaScript)
data/          entsteht beim ersten Start, hier liegt alles Geheime
```

Die Dateien in `app/` tun nichts, wenn man sie direkt aufruft, alles läuft über `index.php`. Unter Apache sperrt eine `.htaccess` den Ordner zusätzlich.

### Den Datenordner schützen

LinkVault legt `.htaccess`-Dateien an, die jeden Zugriff auf `data/` sperren. Das wirkt unter Apache, wenn `AllowOverride` eingeschaltet ist. Nginx beachtet `.htaccess` nicht, dort gehört dieser Block in die `server { }`-Sektion (derselbe Text liegt auch in `data/nginx-deny.conf`):

```nginx
location ^~ /linkvault/data/ {
    deny all;
    return 404;
}
```

Der Pfad muss zu dem Ordner passen, in dem LinkVault liegt. Im Beispiel ist das `/linkvault/`. Liegt es direkt im Hauptverzeichnis der Domain, heißt die Zeile `location ^~ /data/ {`. Stimmt der Pfad nicht, greift die Regel nicht und `data/` ist offen. LinkVault schreibt den passenden Pfad selbst in `data/nginx-deny.conf`.

Bitte testen. Hier darf **keine** 200 herauskommen:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://deine-domain.example/linkvault/data/lv_auth.json
```

LinkVault prüft das auch selbst: Ist `data/` von außen abrufbar, bekommt der Administrator nach dem Anmelden einen deutlichen Hinweis, und zwar so lange, bis der Ordner gesperrt ist.

Alles in `data/` ist verschlüsselt oder gehasht, ein Leck wäre also nicht sofort eine Katastrophe. Ein Angreifer hätte damit aber das Material, um Passwörter in Ruhe offline durchzuprobieren, und genau das soll er nicht bekommen.

## Aktualisieren

Die neue `linkvault-install.php` hochladen und aufrufen. Sie erkennt die vorhandene Installation, ersetzt nur `index.php` und `app/` und löscht sich wieder. `data/` bleibt, wie es ist. Ältere Datenformate werden bei der nächsten Anmeldung von selbst umgestellt.

Von Hand geht es genauso: `index.php` und den Ordner `app/` durch die neue Fassung ersetzen.

**Von 3.5.0 oder älter:** Bis dahin bestand LinkVault nur aus der `index.php`. Seitdem gehört der Ordner `app/` dazu. Wer nur die `index.php` austauscht, bekommt einen Hinweis, dass `app/` fehlt. Eigene Werte in den Konstanten oben in der `index.php` danach wieder eintragen.

### Ein Release bauen

Nur für Leute, die LinkVault selbst weitergeben wollen, zum Benutzen braucht das niemand:

```bash
php tools/build-release.php
```

Das legt `dist/linkvault-install.php` und `dist/linkvault-<Version>.zip` an. Im Repository erledigt das ein Workflow: unter *Actions → Release → Run workflow* per Knopf, oder von selbst, sobald ein Tag wie `LinkVault-3.6.0` gepusht wird.

## `data/` niemals veröffentlichen

Der Code enthält keine Zugangsdaten, Schlüssel oder persönlichen Angaben. Alles Geheime entsteht beim ersten Start und liegt in `data/`. Die `.gitignore` in diesem Repository schließt den Ordner aus. Das soll so bleiben.

## Sicherheitslücken melden

Bitte ein Issue aufmachen. Lässt sich das Problem ausnutzen, beschreib es zuerst ohne fertigen Angriff.

## 📖 Mehr

**[Ausführliche Anleitung](ANLEITUNG.md):** alle Funktionen und Tastenkürzel, Konten und Rollen, wie deine Daten geschützt sind (Schlüssel-Aufbau, Sitzungen, Anmeldung), wogegen das nicht schützt, Backups und Einstellungen.

## ⚠️ Haftungsausschluss

LinkVault ist kostenlose Hobby-Software ohne jede Gewähr, Nutzung auf eigene Gefahr. Leg regelmäßig `.lvbak`-Sicherungen an und bewahre den Wiederherstellungscode gut auf: ohne Passwort und Code kann niemand die Daten wiederherstellen. Soweit gesetzlich zulässig, haftet der Autor nicht für Schäden oder Datenverlust. Siehe Abschnitte 15 und 16 der [Lizenz](LICENSE).

## Lizenz

GNU Affero General Public License v3.0, siehe [LICENSE](LICENSE). Du darfst LinkVault frei benutzen, untersuchen, verändern und weitergeben, privat wie geschäftlich. Wer es weitergibt oder verkauft, verändert oder unverändert, muss das unter derselben Lizenz tun und den Quelltext mitliefern. Das gilt auch für alle, die eine veränderte Fassung anderen als Dienst im Netz anbieten: auch sie müssen ihren Quelltext offenlegen.

## Dank

Schrift: [Inter](https://github.com/rsms/inter) von Rasmus Andersson, SIL Open Font License 1.1, als Auswahl eingebettet.
CSS-Bausteine erzeugt mit [Tailwind CSS](https://tailwindcss.com) (MIT-Lizenz), eingebettet.
