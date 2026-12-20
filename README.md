# Cobe News

**Security-Nachrichten und Hersteller-Advisories, selbst betrieben – abgeglichen mit den Produkten und Versionen, die
ihr wirklich einsetzt.**

[![Container image](https://img.shields.io/badge/ghcr.io-g0urmetd%2Fcobe--news-2496ED?logo=docker&logoColor=white)](https://github.com/G0urmetD/Cobe-News/pkgs/container/cobe-news)

> **English:** Cobe News is a self-hosted tool for security teams: it collects security news from CERTs, vendors and
> the trade press, checks vendor advisories against the exact products and versions you run, and notifies the people
> responsible. The user interface and the built-in handbook are available in German and English; this README and the
> operations reference [`docs/BETRIEB.md`](docs/BETRIEB.md) are in German. The English handbook lives in
> [`docs/handbuch/en/`](docs/handbuch/en/) and in the app under *Documentation*.

Cobe News ist ein selbst betriebenes Werkzeug für Security-Teams. Es sammelt Security-Nachrichten von BSI, CISA,
Herstellern und Fachpresse, prüft Hersteller-Advisories gegen eure genauen Produkte und Versionen, bewertet die
Dringlichkeit mit CISA KEV und EPSS und benachrichtigt Teams und Personen per E-Mail, Microsoft Teams, Threema, Push oder
Webhook.

![Vendor News: gefolgte Produkte mit der Version, die alle bekannten Schwachstellen behebt, nach Dringlichkeit sortiert](docs/images/vendor-news.webp)

## Funktionen

- **News** – 44 eingebaute Feeds (CERTs und Behörden, Hersteller-PSIRTs, Fachpresse, Research, KEV-/EUVD-Kataloge),
  jede Meldung nur einmal, mit Schwere, Themen (ausgenutzt, Zero-Day, Ransomware …) und CVEs; eigene Feeds lassen sich
  ergänzen.
- **Vendor News** – Produkten aus einem kuratierten Katalog oder per CPE folgen, die installierten Versionen eintragen
  und genau sehen, welche Schwachstellen sie betreffen, welche Version sie behebt und wann der Support endet.
  Release-Linien und neue Versionen kommen von endoflife.date, aus den GitHub-Releases des Projekts oder von der
  Release- bzw. Support-Seite des Herstellers.
- **Treffer bestätigen** – einen Treffer gemeinsam als „Nicht betroffen“, „Maßnahme umgesetzt“ oder „Risiko
  akzeptiert“ bewerten, mit Begründung; er zählt dann nicht mehr als offen und meldet sich erst wieder, wenn sich
  Wesentliches ändert (ausgenutzt, höher eingestuft, neue CVEs). Stummschalten bleibt daneben die persönliche Pause.
- **Dringlichkeit** – Befunde nach CVSS, CISA KEV und FIRST EPSS geordnet, aktiv ausgenutzte Lücken zuerst.
- **Beobachtete CVEs** – einzelnen CVEs folgen und benachrichtigt werden, wenn ein Fix erscheint, sie in CISA KEV
  landen oder ihr EPSS-Wert springt.
- **Teams und Zuständigkeit** – Teams aus AD- oder Entra-ID-Gruppen, Produkte je Team, Benachrichtigungen an die
  Zuständigen.
- **Benachrichtigungen** – E-Mail, Microsoft Teams, Slack, Discord, Mattermost, Telegram, Threema (über ein eigenes
  Threema Gateway, auf Wunsch Ende-zu-Ende-verschlüsselt, auch Threema Work), Threema Broadcast, ntfy, Gotify, signierte generische
  Webhooks und Desktop-Push, mit Regeln nach Schwere, Quelle, Thema, Team, Systemen (Hersteller, einzelne Produkte oder
  „Unsere Produkte“ aus Vendor News) und Schlagwörtern. Dazu persönliche Benachrichtigungen je Person per E-Mail,
  Teams, Threema oder Desktop-Push – mit Ruhezeiten, Abwesenheit und Vertretung; die Links führen direkt zum Treffer.
- **Anmeldung** – lokale Konten, Active Directory (LDAP) und Entra ID (OIDC), mit TOTP und Passkeys; auf Wunsch
  merkt sich ein Gerät den zweiten Faktor für eine Weile (ab Werk aus).
- **Betrieb** – Protokoll (Audit-Log), lesende REST-API und Prometheus-Metriken, verschlüsselte Sicherungen mit
  automatischem Rücksicherungs-Test, HTTPS ab Werk.
- Oberfläche auf **Deutsch und Englisch**, helles und dunkles Design (folgt dem System oder wird im Kontomenü gewählt),
  eingebautes Handbuch.

![News: Meldungen aller Quellen mit Schwere, Themen und CVEs](docs/images/news.webp)

![Beobachtete CVEs: einzelne CVEs nach Produkt gruppiert, mit Schwere, KEV, EPSS und Fix](docs/images/watched-cves.webp)

![Kanäle: E-Mail, Microsoft Teams, Slack, Discord, Telegram, Mattermost, Threema, Threema Broadcast, ntfy, Gotify und Webhook](docs/images/channels.png)

## Schnellstart

Voraussetzung: Git und Docker mit Docker Compose v2 (`docker compose version`); unter Windows die Befehle in WSL 2
ausführen.

```bash
git clone https://github.com/G0urmetD/Cobe-News.git cobe-news
cd cobe-news
scripts/setup-env.sh              # .env mit erzeugten Passwörtern; unter Linux bekommt die App data/ (UID 10001, fragt nach dem sudo-Passwort)
docker compose up -d --build      # App, PostgreSQL 18 und nginx (HTTPS) – der erste Build dauert einige Minuten
docker compose logs app | grep -A1 "Setup token"
```

Bricht `scripts/setup-env.sh` mit einem Fehler ab, muss jemand mit Root-Rechten den angezeigten Befehl ausführen
(`sudo chown -R 10001:10001 data`) – vorher startet die App nicht.

**<https://localhost:8095>** öffnen (das selbstsignierte Zertifikat löst beim ersten Aufruf eine Browser-Warnung aus),
das einmalige Setup-Token aus dem Log eingeben (60 Minuten gültig) und das erste Admin-Konto mit einer
Authenticator-App (TOTP) anlegen. Danach die Quellen unter *Einstellungen* (Zahnrad oben rechts) *→ Integrationen →
News* einschalten und unter *Vendor News* den eigenen Produkten folgen.

**Auf einem Server**, der von anderen Rechnern aus aufgerufen wird: Ab Werk lauscht Cobe News nur auf dem eigenen
Rechner. Dafür in `.env` zwei Zeilen ergänzen und danach `docker compose up -d`:

```bash
BIND=0.0.0.0                              # von anderen Rechnern erreichbar
BASE_URL=https://news.example.org:8095    # genau die Adresse, die im Browser eingegeben wird (Name oder IP)
```

Andere Namen oder IPs beantwortet Cobe News mit „421 Unbekannter Hostname“ – weitere trägt man in `TLS_NAMES` ein.
Zertifikat, Reverse Proxy und ausgehender Proxy werden ebenfalls in `.env` gesetzt – siehe
[`.env.example`](.env.example). Hinter einem eigenen Reverse Proxy auf demselben Host (nginx, Traefik …) ist
`PROXY_ENABLED=0` der einzige Schalter – den Proxy auf `http://127.0.0.1:8096` zeigen lassen
([`docs/BETRIEB.md`](docs/BETRIEB.md#https), Abschnitt 3).

**Startet etwas nicht**, zeigen `docker compose ps` und `docker compose logs app` den Grund – die App nennt beim Start,
was fehlt (z. B. Schreibrechte auf `data/`).

Drei Container, alle lokal gebaut: die App, die Datenbank (PostgreSQL 18, das bei jedem Start die eigene Rolle der App
einrichtet) und der Proxy (nginx). Statt zu bauen, lassen sich die veröffentlichten, signierten Images
`ghcr.io/g0urmetd/cobe-news`, `…/cobe-news-db` und `…/cobe-news-proxy` betreiben: in `.env`
`COMPOSE_FILE=docker-compose.yml:docker-compose.image.yml` und `COBE_NEWS_VERSION=<Version>` setzen, dann
`docker compose pull && docker compose up -d` – wie man die Signaturen mit cosign prüft:
[`docs/BETRIEB.md`](docs/BETRIEB.md#veröffentlichtes-image-statt-lokalem-build). Ohne diese beiden Zeilen ändert sich
nichts. Vorabversionen zum Testen sind auf GitHub als Pre-release markiert; ihre Images tragen nur den vollen Tag
(z. B. `COBE_NEWS_VERSION=0.1.62-rc.1`), nie `latest` – siehe [`docs/BETRIEB.md`](docs/BETRIEB.md#release).

Mit Portainer (ohne Checkout): [`docker-compose.portainer.yml`](docker-compose.portainer.yml) in den Web-Editor des
Stacks einfügen und einen der beiden Blöcke mit Umgebungsvariablen oben in der Datei eintragen (mit oder ohne eigenen
Reverse Proxy: Passwörter, `BASE_URL` und ein Schalter) – siehe [`docs/BETRIEB.md`](docs/BETRIEB.md#portainer-stack-editor).

## Dokumentation

- **Handbuch in der App** – Kontomenü oben rechts → *Dokumentation* (`/docs`), Deutsch und Englisch: Einrichtung,
  Anmeldung, Kanäle und Regeln, Vendor News, Sicherungen, API und FAQ. Die Quelle liegt in
  [`docs/handbuch/`](docs/handbuch/README.md).
- **Betriebs-Referenz** – [`docs/BETRIEB.md`](docs/BETRIEB.md): Konfiguration, HTTPS, Netz, PostgreSQL, Sicherung und
  Wiederherstellung, Katalogpflege, Entwicklung und Tests.
- **Befunde von Image-Scannern** – [`docs/SICHERHEIT-SCANS.md`](docs/SICHERHEIT-SCANS.md): was die Prüfung im Release
  zusichert, warum Befunde ohne Korrektur bleiben, wie man selbst scannt (`scripts/scan-images.sh`).
- **Änderungen** – [`CHANGELOG.md`](CHANGELOG.md).

## Sicherheit

Schwachstellen bitte nicht in öffentlichen Issues melden, sondern vertraulich über
[GitHub Security Advisories](https://github.com/G0urmetD/Cobe-News/security/advisories/new) dieses Repositorys.

## Lizenz

[MIT](LICENSE)
