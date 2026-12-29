# Changelog

Versionierung: 0.1.x – jede Änderung erhöht die letzte Stelle.

## 0.1.62 – Neues Aussehen, neues Logo, Vorabversionen

### Neu
- **Neues Aussehen**: Cobe News sieht aus wie ein modernes Verwaltungsportal – neutrale Flächen, Blau nur für Aktionen, Links und Auswahl, Kopfzeile mit Logo, Aktivität (Admins), Einstellungen und Kontomenü, links die Navigation mit Auswahlbalken, Seitenkopf mit Pfad, Titel und ⓘ statt langer Erklärsätze, Aktionen oben rechts. Schwere als farbiges Quadrat mit Text, Zustände als Symbol mit Text; Hinweise als schlichte Zeilen, Warnungen und Fehler als Meldungsleisten. Neue Symbole (Fluent) und die Systemschrift (Segoe UI auf Windows).
- **Neues Logo**: eine Kachel mit Viertelkreis-Ausschnitt und Punkt – in der Kopfzeile, bei der Anmeldung, als Favicon (hell und dunkel nach dem System) und im App-Symbol für Benachrichtigungen.
- **Kontomenü** oben rechts: Profil, Sprache, Darstellung, Handbuch, Version und Abmelden; die Einstellungen über das Zahnrad (Admins). Auf dem Telefon stehen Sprache, Darstellung, die Einstellungen und der Hinweis auf eine neue Version direkt im Menü.
- **Vorabversionen auf GitHub**: Ein Tag `v0.1.62-rc.1` baut, prüft und signiert wie ein Release, die Images heißen aber nur `…:0.1.62-rc.1` (nie `:0.1.62`, nie `:latest`) und der GitHub-Release ist als Pre-release markiert – zum Testen von Dingen, die sich vorab nicht selbst prüfen lassen (BETRIEB.md, Release).
- **Abwesenheit: Schalter „Filter der Vertretung nicht anwenden“** (ab Werk an, auch für bestehende Abwesenheiten): Was die Vertretung für die abwesende Person bekommt, entscheidet deren Filter. Ausgeschaltet zählt der Filter der Vertretung, und was er nicht durchlässt, geht an die abwesende Person. Dazu ein Hinweis, wenn die Vertretung keinen nutzbaren Weg hat.
- **Regeln: Schalter „Ältere Meldungen melden, sobald sie aktiv ausgenutzt werden“** (ab Werk an, auch bei bestehenden Regeln): Nimmt CISA oder ENISA eine Schwachstelle neu auf, kommt auch die ältere Meldung dazu, höchstens einmal je Kanal. Bei persönlichen Security-Meldungen gilt das immer, aber nur für Meldungen, die die Person noch nicht bekommen hat. Das Update löst dabei nichts nachträglich aus.
- **Versions-Linien für alle Produkte**: Bisher fehlten sie bei 384 Produkten des Katalogs, u. a. bei TeamViewer. Jetzt hat jedes Produkt Linien aus endoflife.date, GitHub, den Release Notes oder der Support-Seite des Herstellers – oder die Seite nennt den Grund, warum es keine gibt (z. B. eigene Versionsnummern je Modell). Quelle und Prüfdatum stehen darunter. Damit stehen bei vielen Produkten erstmals auch Support-Enden: Nach dem Update kann deshalb die Dringlichkeit steigen, eine Nachricht kommt nur für Termine dieser Tage. Ein Test verhindert, dass ein neues Produkt ohne Linien in den Katalog kommt.
- **Unbekannte Versionen fallen auf**: Passt eine eingetragene Version nicht zu dem, was die Quellen kennen (TeamViewer 4.35, obwohl Linie 4 mit 4.1 endete), warnt das Formular, nennt die bekannten Versionen und bietet „Trotzdem eintragen“ an. Treffer einer solchen Version tragen „Version unbekannt – bitte prüfen“ statt „Betroffen“, und sie steht unter „Versionen prüfen“, bis jemand sie korrigiert oder bestätigt. Auch bereits eingetragene Versionen werden geprüft. Bewertung, Zahlen und Benachrichtigungen ändern sich dadurch nicht.
- **Threema Gateway im Basis-Modus**: Für Gateway-IDs, die nur mit ID und API-Secret senden (`send_simple`), reicht jetzt der Modus „Basis“ – ohne privaten Schlüssel. Threema verschlüsselt dann selbst und kann den Text dabei lesen; das steht auch bei jeder Person, die den Weg nutzt. End-to-End bleibt Vorgabe und Empfehlung, bestehende Einrichtungen ändern sich nicht. Bisher ließ sich eine solche ID nicht einschalten.
- **Threema: mehrere Empfänger auf einmal**: „Mehrere einfügen“ nimmt eine Liste, eine ID je Zeile mit Bezeichnung oder die Liste aus einem Skript, und zeigt vor dem Hinzufügen, was erkannt wurde. Jede Person bestätigt ihre ID weiterhin mit einem eigenen Code.
- **Support-Ende je Edition**: Hat ein Build mehrere Editionen mit eigenem Support-Ende (Windows Home/Pro, Enterprise, LTSC), nennt die Karte alle mit Datum.

### Verbessert
- **Nach dem Update keine Nachrichtenflut**: Was nur durch die bessere Erkennung neu erscheint, steht sofort bei den Treffern, wird aber nicht einzeln gemeldet. Ausnahme: betroffene, bisher unbekannte Schwachstellen, die seit höchstens 30 Tagen aktiv ausgenutzt werden. Was die NVD nach dem Update neu auswertet, wird weiterhin gemeldet.
- **„Treffer bestätigen“** bleibt bestehen, wenn Cobe News denselben Eintrag nur genauer liest.
- **Anmeldung und Einrichtung ohne Sprach- und Darstellungsumschalter**: Vor der Anmeldung gilt eine im Browser getroffene Wahl, sonst die Browsersprache (Englisch für „en…“, sonst Deutsch); die Darstellung folgt dem System. Geändert wird beides angemeldet im Kontomenü oder im Profil – erst dann wird es gespeichert.
- **News**: ungelesene Meldungen mit blauem Balken am Rand und fettem Titel statt eines Punkts; kritische Meldungen ohne roten Rahmen.
- **Vendor News**: Kacheln und Produktkarten neu geordnet (Kategorie und Bewertung rutschen bei wenig Platz unter den Namen, nichts überlappt mehr); in der Navigation die Zahl der betroffenen gefolgten Produkte statt eines roten Punkts (in derselben Auswahl „Mein Team / Alle“ wie die Seite); Such- und Filterzeile auf Tablet und Telefon zweizeilig.
- **Einstellungen**: Bereichsliste links ab 1280 px, darunter eine Bereichsauswahl; alle Bereiche ohne getönte Kästen und Großbuchstaben-Beschriftungen, Listen bis an den Rand ihrer Karte, Tastaturfokus überall sichtbar, auf dem Telefon nichts mehr seitlich zu scrollen (u. a. TLS, Sicherung).
- **Fehler der Quellen lesbar**: statt Codes wie „http_5xx:503“ ein Text wie „Serverfehler bei der Quelle (HTTP 503) – meist vorübergehend“.
- **Protokoll**: Änderungen zeigen den alten Wert durchgestrichen und den neuen daneben statt rot/grün.
- **Kanäle**: Eine einzelne abgelehnte Nachricht oder ein nicht erreichbarer Threema-Empfänger hält den Kanal nicht mehr auf; Cobe News versucht sie für sich erneut und gibt nach einigen Versuchen auf, von Hand lässt sie sich weiter senden. Eine abgelehnte Sammelnachricht wird geteilt, bis nur die betroffene Meldung übrig bleibt. `Retry-After` gilt auch als Datum und bei HTTP 503.
- **Abgelehnte E-Mail-Empfänger** stehen mit der Antwort des Mailservers am Kanal und im Zustellprotokoll („Teilweise zugestellt“), auch beim Testen und beim Weiterleiten; die übrigen bekommen die Mail genau einmal.
- **Threema**: Ein Empfänger, dessen Zustellung dauerhaft scheitert, wird pausiert; „Fortsetzen“ nimmt ihn ohne neuen Code wieder auf. „Prüfen“ unterscheidet „passt“, „gehört nicht zu dieser Gateway-ID“ (es wird nichts gesendet) und „nicht prüfbar“ (hält nichts an). Nicht mehr lesbare Geheimnisse werden angezeigt und lassen sich mit demselben Schlüssel reparieren.
- **Weiterleiten**: Erreicht ein Threema-Kanal nur einen Teil, steht da, wer die Nachricht hat und wem sie fehlt; ein erneuter Klick innerhalb von 10 Minuten geht nur an diese.
- **Schlagwörter, Ausschlüsse und Suche** finden auch typografische Striche und Apostrophe („PAN‑OS“, „Let’s Encrypt“).
- **Wochenrückblick**: beginnt beim vorigen Rückblick (höchstens 14 Tage zurück) und nennt den tatsächlichen Zeitraum.

### Fixes
- **Versionen eintragen**: Der Produktname davor („Splunk Enterprise 10.4.0“, „FortiOS 7.4.8“, „v15.85.3“) und Formen, die das Formular bisher ablehnte (Ivanti 25.1.4.1, Windows Server 2012 R2, „Version 24H2 (OS Build …)“), werden angenommen. Bereiche, Listen und Datumsangaben („<1.2“, „1.0 - 2.0“, „12/2024“) werden abgelehnt statt als Version gespeichert. Dieselbe Version in anderer Schreibweise gilt nicht mehr als zweite.
- **Richtige Linie und richtiges Support-Ende**: Exchange, SharePoint und SAP hatten keine Linie, SQL Server 2016 das Support-Ende des falschen Service Packs, Windows Server 2019 das der Version 1809, einzelne Geräte das eines anderen Modells. Firefox ESR und Jenkins zeigen nur ihre eigenen Linien, die neueste steht oben.
- **Release-Quellen**, deren Adresse ein Update ändert (Passwork), werden sofort neu gelesen statt erst nach der Fehlerpause der alten Adresse.
- **„Aktuell“** steht nicht mehr bei Versionen, deren neuesten Build die Quelle nicht nennt (Windows, Exchange ohne Security Update).
- **„Erschienen“ einer Linie** steht nur noch da, wenn die Seite des Herstellers ihre erste Version nennt – bisher teils das Datum des neuesten Patches. Passwork liefert nach dem Umbau der Seite wieder Versionen.
- **Fehlende Schwachstellen**: Für viele Produkte fragte Cobe News die NVD unter veralteten oder unvollständigen Produktnamen ab (u. a. Cisco ASA, FTD und FMC, SonicWall SMA 100). Der ganze Katalog ist geprüft, über 280 Produkte sind korrigiert oder ergänzt. Windows 10/11, Go, RabbitMQ, vCenter, PostgreSQL, NetScaler und andere erscheinen jetzt schon, bevor die NVD den Eintrag ausgewertet hat.
- **Schwachstellen ohne Auswertung durch die NVD** fehlten, wenn der Hersteller das Produkt im Eintrag anders schreibt als der Katalog. Jetzt kommen sie sofort an: mit Abkürzung in Klammern (ClearPass, Zimbra, SEPPmail), mit Modell (PowerStore, DrayTek Vigor, CODESYS, Moxa NPort, WAGO), mit „(On-Premise)“ oder als Edition (Ivanti Neurons for ITSM, Vault Enterprise, VMware Workstation). Dasselbe gilt für Red Hat OpenShift, Satellite, JBoss EAP und Ansible Automation Platform sowie Firefox, Chrome, macOS, Android und viele weitere.
- **Produkte, die wie ihr Hersteller heißen** oder unter einem anderen Namen gemeldet werden, bekamen neue CVEs ebenfalls nicht: u. a. Symfony, Salt, Plesk, Mautic, Nextcloud, BookStack, Teleport, Qt, Keycloak, Kong, authentik, KeePassXC, Puppet Core und HPE Instant On. Eine später gefolgte Oracle E-Business Suite bekommt jetzt auch ihre bereits gespeicherten CVEs.
- **PaperCut und Gitea**: Neue CVEs kamen nicht an, weil die Einträge die Produkte anders nennen („NG, MF“, „go-gitea“). Darunter sind zwei PaperCut-Lücken vom 28. Dezember 2026, eine davon kritisch (CVE-2026-160620, behoben in 26.0.8 und 25.0.15).
- **Siemens**: Hinweise und CVEs mit der Release-Linie oder dem Modell im Namen erreichen jetzt WinCC, TIA Portal, S7-1200/1500, SCALANCE und RUGGEDCOM ROS.
- **Neu zugeordnet**: Aruba EdgeConnect, FactoryTalk View SE, Ivanti Neurons for ITSM und WithSecure Elements bekommen auch die Einträge, die der Hersteller unter einem anderen Namen führt.
- **Falsch zugeordnet**: Firefox für iOS, Qt for MCUs und MQ for HPE NonStop zählen nicht mehr zu Firefox, Qt und IBM MQ; Veeam Backup for Microsoft 365 bekommt seine eigenen CVEs. Auch PLCnext Engineer, ControlLogix 5370/5570 und eine Anwendung zu SAP HANA werden nicht mehr mit den eigentlichen Produkten vermischt.
- **Aktiv ausgenutzte Schwachstellen ohne Treffer**: SAP NetWeaver, Oracle E-Business Suite, Adobe Commerce/Magento, TeamViewer, Commvault und Barracuda ESG bekamen einzelne CVEs aus der CISA-Liste gar nicht oder erst nach der Auswertung durch die NVD. Neu im Katalog: die Plattform von Microsoft Defender.
- **Versionsbereiche in Worten** („v1.32.0 - v1.32.5“, „10.4.0 to 10.4.1“) galten als einzelne Version, Versionen dazwischen als nicht betroffen (u. a. Kubernetes, Joomla, Jira, MySQL).
- **Fälschlich „nicht betroffen“**: Lange Versionslisten (Cisco IOS XE, ASA) wurden nach 200 Einträgen abgeschnitten, neuere Versionen galten dann als nicht betroffen. Auch Versionszweige wie „8.5“, FreeBSD-Patchstände und Check-Point-Takes werden richtig gelesen. Bereits gespeicherte Einträge lädt Cobe News nach dem Update selbst neu.
- **Im Zweifel „möglicherweise betroffen“**: Unlesbare, widersprüchliche oder unvollständige Angaben führen nicht mehr zu „nicht betroffen“. Das gilt auch, wenn CISA eine Version als betroffen nennt und die NVD nicht (u. a. ArubaOS, Concrete CMS, Rubrik) und wenn ein Eintrag nur Paketversionen oder einzelne Modelle nennt (Red Hat).
- **Produkte mit vielen Modellen** (u. a. S7-1500, SCALANCE, RUGGEDCOM) sind nur noch „nicht betroffen“, wenn das für alle Modelle gilt. Als Korrektur erscheint nur eine aus der eigenen Hauptlinie.
- **Andere Zählweise**: Zählt ein CVE-Eintrag etwas anderes als die installierte Version (OpenStack-Komponenten, LMDB in OpenLDAP, Rancher Fleet), steht dort „möglicherweise betroffen“ statt „nicht betroffen“.
- **Release-Linie im Produktnamen** wird bei allen Herstellern gelesen (ColdFusion 2025, IGEL OS 11 und 12, Azure DevOps Server 2025, Acronis Cyber Protect 16), ebenso „2025 Update 14“ und „Patch 9“.
- **Empfohlene Version**: Die angezeigte Fix-Version ist nicht mehr selbst betroffen, keine Vorabversion und möglichst aus dem installierten Versionszweig, bei PAN-OS und Panorama auch der passende Hotfix.
- **Fälschlich „betroffen“** auf aktualisierten Systemen: u. a. nginx, BIG-IP, Traefik, MySQL, NetScaler (Standard und FIPS getrennt), ESXi, Ivanti und Juniper, dazu QNAP ohne Build-Angabe, Grafana-Sicherheitsbuilds („+security“), PAN-OS-Hotfixes, Zabbix, NGINX Plus und Magento-Patches. HPE und Aruba (z. B. ClearPass) zeigen Versionen über dem letzten betroffenen Stand als „möglicherweise betroffen“. Cisco-ISE-Patches und OpenSSL-Versionen wie 1.1.1zb werden richtig verglichen.
- **Fix aus der Herstellerangabe**: Nennt ein Eintrag die letzte betroffene und danach die erste nicht betroffene Version (z. B. ColdFusion 2025 Update 14 und 15), zeigt Vendor News diese als Zielversion. Nennen die Quellen keinen Fix, steht dort „Noch kein Fix genannt“ statt „Noch kein Fix“.
- **vCenter 8.0 U3b und 7.0 U3s** galten bei der aktiv ausgenutzten CVE-2024-38812 als behoben, weil der CVE-Eintrag nie berichtigt wurde. Laut VMware reichen erst 8.0 U3d, 8.0 U2e und 7.0 U3t. Auch FortiSIEM (CVE-2023-34992, CVE-2024-23109) und Veeam Agent für Windows (CVE-2025-24287, bis 6.3.1.1074) sind berichtigt. Solche Fälle stehen jetzt mit Quelle in einer geprüften Korrekturliste (BETRIEB.md).
- **Nur die letzte betroffene Version genannt** (u. a. Ivanti Connect Secure, Policy Secure, EPM und EPMM): Ältere Versionen gelten nicht mehr als nicht betroffen.
- **Mehrere Korrekturen in einem Feld** („<4.4.18, <5.2.9, <6.0.7“, u. a. Mautic und Nextcloud): Jede gilt jetzt für ihren eigenen Versionszweig.
- **Grafana** 11.0.6, 11.1.7 und 11.2.2 galten bei CVE-2024-9264 als behoben. Betroffen sind sie ebenfalls, empfohlen wird der Sicherheitsbuild.
- **Firmware ohne Build-Angabe**: Zyxel-Switches ohne Klammerzusatz und Dell PowerProtect Data Manager erscheinen als „möglicherweise betroffen“, wenn erst der Build entscheidet. Sonderstände von Brocade Fabric OS („_cbn“) werden richtig verglichen.
- **Vorabversionen** wie „-b1“, „-next“ (Angular) und „-latest“ (Discourse) gelten als älter als die fertige Version.
- **Unlesbare Herstellerangaben**: Nennt eine solche Angabe die eingesetzte Version, überstimmt die NVD sie nicht mehr mit „nicht betroffen“ (u. a. FreeBSD, Cortex XDR, SonicOS).
- **AMD-Firmware**: Versionsnummern werden nur noch innerhalb derselben Prozessorserie verglichen.
- **VMware und Spring**: Versionen außerhalb des Supports, die ein Eintrag nicht nennt, erscheinen als „möglicherweise betroffen“.
- Liefert die NVD weniger Einträge als angekündigt, wird die Abfrage wiederholt.
- **Abwesenheit**: Eine Meldung, die der Filter der Vertretung nicht durchließ, kam bei niemandem an. Was die Vertretung schon hat, kommt nicht noch einmal an die abwesende Person; was bei ihr sicher nicht ankommt, geht an die abwesende Person. Nach dem Update kommen solche Meldungen der letzten 7 Tage einmal gesammelt. Eine spätere Abwesenheit ersetzt keine laufende mehr.
- **Nachrichten, die nicht ankamen und doch als gesendet galten**: Lehnt der Proxy die Verbindung ab oder kommt keine zustande (auch DNS), versucht Cobe News es erneut – bei Threema, Teams, Desktop-Push und E-Mail.
- **Vorübergehende Absagen des Mailservers** (z. B. Greylisting) kosteten persönliche Meldungen, Wochenrückblick und Willkommens-Mail; jetzt folgt ein neuer Versuch.
- **Doppelte Nachrichten** nach einem Teilfehler (Threema, Desktop-Push), wenn eine Gegenstelle mit 200 antwortet und dann abbricht und wenn „Erneut senden“, „Testen“ oder eine Weiterleitung auf den automatischen Versuch trifft.
- **„Treffer bestätigen“** hielt nicht, wenn dieselbe Version zweimal eingetragen war (zwei Standorte, HA-Paar).
- **Wartende persönliche Meldungen** gingen verloren, wenn jemand seine Auswahl erweiterte, das Team wechselte oder das Threema Gateway kurz aus war. Wieder aktivierte Konten bekommen nichts aus der Zeit, in der sie deaktiviert waren.
- Ein neues Advisory, das eine bekannte CVE mitnennt, meldete seine neuen CVEs nicht.
- Ein Datenbankfehler bei den Regeln eines Kanals ließ auch die folgenden Kanäle stumm; er betrifft nur noch diesen und steht dort.
- Links in Sammelnachrichten (Discord, Mattermost, Teams) brachen bei gekürzten Titeln, Mattermost zählte weggelassene Meldungen nicht mit, ntfy-Nachrichten konnten das Größenlimit überschreiten.
- Ein korrigierter E-Mail-Server wird sofort verwendet; Formulare lehnen E-Mail-Adressen und Header-Werte ab, die sich nicht senden lassen.
- **Kopfzeile**: Aktivität, Einstellungen und Kontomenü hatten beim Anklicken verschieden große Flächen; jetzt sind alle drei gleich groß. Menüknöpfe in den Aktionsleisten sehen aus wie die übrigen Befehle dort.
- **Eingeklappte Navigation**: Daneben blieb in Chrome ein grauer Streifen stehen. Die Navigation klappt jetzt ohne Animation ein und aus.
- „Regel bearbeiten“ aus einer Nachricht wartet auf Kanäle und Quellen; nicht gespeicherte Eingaben bleiben nach „Test senden“ erhalten.
- **Threema Gateway**: Ein Code der alten Gateway-ID gilt nach einem Wechsel nicht mehr; eine geleerte Gateway-ID löscht auch ihr Secret; ohne Credits wird wirklich alle 15 Minuten neu abgefragt. Gelöschte Broadcast-Listen stehen nicht mehr zur Auswahl, der Ort des API-Schlüssels ist richtig beschrieben (*Settings › Your profile › API Keys*).
- Das Sicherheitsfenster eines anderen Benutzers hieß „Meine Sitzungen“.
- Eine im Profil gewählte Sprache wurde nicht gespeichert.
- Im Änderungsverlauf (Info-Seite) erschienen Sternchen statt kursiver Menüpfade.
- **Erstinstallation unter Linux**: `scripts/setup-env.sh` gab `data/` nur ohne sudo-Passwort an die App (UID 10001) und sonst bloß einen Hinweis aus – die App startete danach in einer Schleife neu („container cobe-news-app is unhealthy“). Jetzt fragt das Skript im Terminal nach dem sudo-Passwort und bricht mit einem Fehler ab, wenn `data/` der App danach noch nicht gehört. Die README beschreibt die Einrichtung auf einem Server (`BIND`, `BASE_URL`) und wo man nachsieht, wenn etwas nicht startet.

### Sicherheit
- **Abhängigkeiten aktualisiert**, u. a. react-router 8.5.5 (Denial of Service über das Routen-Manifest, Prototype Pollution) und vite 8.4.4 (Codeausführung über den Entwicklungsserver – betrifft nur die Entwicklung, nicht das Image); dazu TypeScript 7, vitest 5, i18next 27, radix-ui 1.9, FastAPI 0.168, SQLAlchemy 2.1.10, cryptography 51 und frische Basis-Images (Node 24.24, PostgreSQL 18.7, nginx 1.30.9). `npm audit` und `uv audit` ohne Befund.
- **Befristete Ausnahmen in der Image-Prüfung**: Liefert die Distribution eine Korrektur noch nicht aus, lässt sich ein einzelner Befund je Image mit Begründung und Enddatum ausnehmen; er bleibt im Scan-Bericht sichtbar (SICHERHEIT-SCANS.md, Befristete Ausnahmen). 0.1.62 braucht keine: Die Images enthalten die korrigierte busybox (CVE-2026-38754, CVE-2026-124747).

### Betrieb
- **Referenzsatz**: 181 geprüfte Fälle mit den Angaben der Hersteller laufen bei jedem Build mit, dazu Zufallstests, dass unklare Daten nie „nicht betroffen“ ergeben.
- **Katalogprüfung vor dem Release**: `python -m app.catalog_nvd` findet veraltete, unbekannte und fehlende Produktnamen und prüft, dass jede aktiv ausgenutzte Schwachstelle eines Herstellers im Katalog ein Produkt erreicht. Was ein CVE-Eintrag selbst als betroffen nennt, darf nie „nicht betroffen“ ergeben, was er als Korrektur nennt, nie „betroffen“. Was die Prüfung nicht fragen konnte, zählt sie auf. Keine Zuordnung der letzten Version darf verloren gehen, und neue CVEs ohne Auswertung, deren Produktname passt, die aber kein Produkt erreichen, werden gemeldet. Dazu prüft sie Produkte mit Modellen je Modell und ob die Zählweise eines Eintrags zum Produkt passt (BETRIEB.md, Release).
- **Migrationen 0051 bis 0055** laufen beim Start von selbst; danach lädt Cobe News viele Einträge der NVD neu, bis dahin steht bei manchen Treffern „möglicherweise betroffen“; keine neue Variable. **Vor dem Update sichern** – auch beim Wechsel von 0.1.62-rc.1. Zurück: die Images der Vorversion und die Datenbank aus der Sicherung vor dem Update.
- **Zurück zu einer älteren Version**: Das Handbuch beschrieb einen Weg, der nach einer Migration nicht funktioniert – die alte Version startet mit der neuen Datenbank nicht. Jetzt steht dort der geprüfte Weg (Datenbank leeren, Sicherung von vor dem Update einspielen), dazu ein Abschnitt, wie man eine Vorabversion ausprobiert.
- **Handbuch durchgesehen**: an das neue Aussehen angepasst, Threema in allen Listen ergänzt (Kanäle, Proxy und Firewall, Grenzen), „Was ist neu“ bis 0.1.62.
- **Release-Notes** nennen von selbst die Versionen, die nie einzeln veröffentlicht wurden (hier 0.1.60 und 0.1.61).
- Threema hinter einem Proxy: Er muss `msgapi.threema.ch` und `broadcast.threema.ch` erlauben (BETRIEB.md).

## 0.1.61 – Threema als Benachrichtigungskanal

### Neu
- **Threema Gateway** (*Einstellungen → Kanäle & Regeln*, Zeile über den Kanälen): Admins richten einmal die Gateway-ID der Organisation im End-to-End-Modus ein – Schlüsselpaar in der App erzeugen oder einen vorhandenen privaten Schlüssel eintragen (Ersetzen fragt nach), Gateway-ID und API-Secret, Schalter an/aus und „Über den Proxy“. „Prüfen“ zeigt die Credits und ob der Schlüssel zu dem bei Threema passt, optional mit einer Testnachricht an eine eigene ID. Unter der Warngrenze (ab Werk 500 Credits) warnt die Zeile.
- **Kanal „Threema“**: Regeln schicken Ende-zu-Ende-verschlüsselt an bis zu 50 Threema-IDs (auch Threema Work). Jede ID gilt erst, wenn die Person den Code aus einer Threema-Nachricht nennt und der Admin ihn bestätigt; der Schlüssel der ID wird dabei festgehalten. Ändert er sich, pausiert nur dieser Empfänger, bis er neu bestätigt ist.
- **Kanal „Threema Broadcast“**: an eine Verteilerliste oder Gruppe von Threema Broadcast – API-Schlüssel eintragen, „Laden“, Broadcast-ID und Ziel aus der Liste wählen.
- **Persönlicher Weg Threema**: Jede Person verknüpft ihre eigene Threema-ID mit einem Code und bekommt darüber Hersteller-News ihrer Produkte, beobachtete CVEs und Security-Meldungen nach eigener Auswahl. „Trennen“ beendet die Verknüpfung; ändert sich der Schlüssel der ID, endet sie von selbst. Admins geben den Weg unter *Einstellungen → Teams → Einstellungen* frei (ab Werk aus). Auch die tägliche Zusammenfassung der Ruhezeiten kann per Threema kommen.

### Verbessert
- **Zustellung je Empfänger**: Scheitert ein Threema-Kanal sicher nur an einzelnen IDs (gebremst, keine Verbindung, Fehler je Empfänger), wiederholt Cobe News es später nur für diese. Bleibt die Antwort nach dem Senden aus oder ist unlesbar, zählt die Nachricht als gesendet und geht nicht noch einmal hinaus (auch bei Threema Broadcast) – lieber eine verlorene als eine doppelte. Fehlende Credits zeigt der Kanal als „Keine Threema-Credits mehr“; die Credits werden danach alle 15 Minuten neu abgefragt.
- **Sicher nicht gesendet heißt: später noch einmal**: Kommt keine Verbindung zustande oder scheitert schon die Abfrage des Empfängerschlüssels, versucht Cobe News es später erneut – auch beim persönlichen Weg. Ein Bestätigungscode, der sicher nicht hinausging, zählt nicht gegen die Code-Grenzen. Reicht die Zeit einer Zustellrunde nicht mehr für eine neue Anfrage, startet sie erst in der nächsten Runde.
- **Absender freigeben**: Blockiert die Threema-App unbekannte Absender (bei Threema Work oft von der Firma vorgegeben), verwirft sie die Nachrichten still, obwohl Threema „gesendet“ meldet. Beim Verknüpfen zeigt Cobe News deshalb die Gateway-ID als Absender und den Hinweis, sie in Threema als Kontakt zu speichern; Handbuch und Betriebsdoku beschreiben es.
- **Zustellprotokoll und Fehler** kennen die neuen Kanäle; Hilfe und Handbuch (Benachrichtigungen, Anmeldung, Betrieb) beschreiben Gateway, Kanäle und persönlichen Weg.

### Sicherheit
- **Ende-zu-Ende verschlüsselt**: Cobe News verschlüsselt jede Threema-Nachricht selbst (NaCl, PyNaCl 1.6.2); Threema sieht den Text nicht. Text aus Feeds kann kein Threema-Format und keine Erwähnung auslösen.
- **Privater Schlüssel des Gateways**: Ein in der App erzeugter privater Schlüssel wird genau einmal zum Sichern angezeigt – Threema behält den Schlüssel einer Gateway-ID für immer, ohne ihn ist die ID verloren. Ist der Schlüssel des eingeschalteten Gateways bei Threema bestätigt, lässt er sich nicht ersetzen; nach einem Ersetzen sendet Cobe News nichts, bis „Prüfen“ die Übereinstimmung zeigt. Eine Ablehnung beim Senden (HTTP 400) pausiert keine Empfänger und beendet keine Verknüpfungen.
- **Geheimnisse**: API-Secret und privater Schlüssel des Gateways sowie der Broadcast-API-Schlüssel liegen verschlüsselt wie alle Geheimnisse, gehen nie an den Browser zurück und erscheinen nie in Fehlern, Logs oder im Protokoll. Ein Wechsel der Gateway-ID pausiert alle Empfänger und beendet alle persönlichen Verknüpfungen – ein neuer Absender braucht neue Bestätigungen.
- **Feste Ziele**: nur `https://msgapi.threema.ch` und `https://broadcast.threema.ch`, TLS geprüft, nur öffentliche Adressen, keine Weiterleitungen, Zeitlimits. Codes sind begrenzt (Kanal: einer pro Minute je Empfänger, 20 pro Stunde; persönlich: fünf pro Stunde je Person, drei pro Stunde je ID), gelten 10 Minuten und verfallen nach fünf falschen Versuchen; gespeichert wird nur ihr Hash. Änderungen am Gateway sowie Hinzufügen, Bestätigen und Entfernen von Empfängern stehen im Protokoll.

### Betrieb
- **Neuer ausgehender Verkehr nur, wenn Threema eingerichtet ist**: https zu `msgapi.threema.ch` (Versand, Schlüssel, Credits – die Credits alle sechs Stunden, solange das Gateway an ist) und zu `broadcast.threema.ch`; über `HTTPS_PROXY`, wenn gesetzt (Schalter „Über den Proxy“, ab Werk an). Eingehend nichts, keine neue Variable in der `.env`.
- **Migration 0050**: zwei neue Tabellen (`notify_threema_recipients`, `person_threema`) und neue Spalten in `person_notify` und `person_news`, die aus starten – bestehende Daten ändern sich nicht. **Zurück auf 0.1.60** wie bei jedem Update (Images der Vorversion, Datenbank aus dem Backup vor dem Update); der Downgrade der Migration entfernt die Tabellen, Spalten und alle Threema-Kanäle.

## 0.1.60 – Neu gefolgte Produkte direkt zur Version, Sicherung ohne Speicherabbruch

### Neu
- **„Version eintragen“ direkt nach dem Folgen**: Wer im Katalog einem Produkt folgt (kein Cloud-Dienst), bekommt in der Meldung den Knopf „Version eintragen“ – er öffnet das Produkt gleich im Reiter „Versionen“.
- **Abschnitt „Neu gefolgt – noch ohne Version“**: Über der Übersicht stehen für Admins die Produkte, denen in den letzten 14 Tagen gefolgt wurde (auch wieder eingeschaltete) und die noch keine Version haben – unabhängig von Filtern und Status-Leiste, je mit dem Weg zum Versionsformular. Mit der ersten Version verschwindet das Produkt dort.

### Fixes
- **Kein „Alles aktuell“ vor dem ersten Abruf**: Ein gerade gefolgtes Produkt stand bis zum ersten Abruf seiner Quellen grün unter „Alles aktuell“ (z. B. Exchange Online), obwohl noch nichts bekannt war. Jetzt zeigt die Karte (auch in der Listenansicht) „Daten werden geladen“ und zählt unter „Möglicherweise“, bis die NVD-, CSAF- und Hersteller-Abfragen des Produkts einmal geantwortet haben (eine Quelle, die uns dauerhaft ablehnt, nach drei Versuchen).
- **Sicherung beendete die App**: Die Sicherung läuft im App-Container und braucht dort einen zweiten Prozess und 128 MiB für die Verschlüsselung. Mit der Standard-Grenze von 512 MiB beendete Docker die App dabei manchmal (Speicher voll) – die Sicherung brach ab, die App startete neu. Die Standard-Grenze `APP_MEM` ist jetzt 768m; wer `APP_MEM` selbst gesetzt hat, prüft den Wert.

### Sicherheit
- **Basis-Images aktualisiert**: Node-, Python-, PostgreSQL- und nginx-Image auf dem neuesten Stand ihrer Linie (neue Digests).

### Betrieb
- Keine Migration. **Zurück auf 0.1.59** wie bei jedem Update (Images der Vorversion, Datenbank aus dem Backup vor dem Update).

## 0.1.59 – Release-Linien vollständig und nach Versionsnummer

### Neu
- **Release-Daten für ServiceDesk Plus und ADSelfService Plus**: Cobe News liest die Builds aus den Release Notes von ManageEngine; der Build ist die Version, die Hauptversion die Linie (14.6 Build 14600 → Update auf 14.9 Build 14990, neuere Linie 16).
- **Release-Daten für 18 weitere Produkte**: KeePassXC, Dockge, DFIR-IRIS, Fluentd, Helm, privacyIDEA, Rspamd, Unbound, 7-Zip, Nagios Core, WildFly, ownCloud, Harvester, Elastic Agent, ScubaGear, PingCastle, GPOZaurr und Seafile bekommen Release-Linien aus ihren GitHub-Releases.

### Verbessert
- **Vollständige Versionsgeschichte aus GitHub**: Der Releases-Feed nennt nur die neuesten 10 Releases – ältere Versionen und Linien kommen jetzt aus den Git-Tags des Projekts (ohne Token, ohne GitHub-API; beim ersten Abruf, dann wöchentlich). Bei Wazuh erscheinen so 4.11 bis 4.13 und ältere Linien; die nachgetragenen Versionen lösen keine Meldungen aus.
- **Release-Quelle sagt, wie vollständig sie ist**: Unter den Release-Linien steht, ob alle Versionen bekannt sind oder nur die neuesten Releases; lange Listen sind eingeklappt („Ältere Linien anzeigen“).
- **Tags ohne Release warten**: Ein Tag, der neuer ist als alles, was der Feed veröffentlicht hat (z. B. ein nie veröffentlichtes v15.0.0), zählt erst, wenn der Release erscheint oder der Tag bei der nächsten wöchentlichen Abfrage noch da ist.
- **Feed nur mit Vorabversionen ist kein Fehler mehr**: Solange die Tags stabile Versionen kennen (DFIR-IRIS), gilt die Quelle als in Ordnung.

### Fixes
- **„Neuere Linie“ nach Versionsnummer statt Datum**: Ein später Patch einer älteren Linie (Wazuh 4.10.5) machte sie fälschlich zur „Neueren Linie“ neben 4.14 – bei GitHub- und Hersteller-Quellen entscheidet jetzt die Versionsnummer.
- **Vorabversion nie als Zielversion**: Nennt eine Lücke nur eine Vorabversion als Fix (z. B. 5.0.0-beta3), steht jetzt „Behoben erst in 5.0.0-beta3 (Vorabversion) – noch keine stabile Version“ statt „Neuere Linie nötig: 5.0“; der Fix trägt die Marke „Vorabversion“, auch in Benachrichtigungen. Auch Formen wie 5.0.0b3, 8.0.0-ea, 11.0.0-M5 oder 1.0.0.CR1 gelten als Vorabversion.
- **Dritte CNA mit Bereich ab 0 bei reinen Vorabversionen**: Nennt nur ein Dritter (nicht der Hersteller) „alle Versionen vor 5.0.0-beta3“ als betroffen, während NVD und Beschreibung nur Vorabversionen nennen (CVE-2026-67307), gilt eine stabile Version jetzt als „möglicherweise betroffen“ statt „betroffen“ – ohne neue Meldung.
- **Release-Titel entscheiden nicht mehr über Vorabversionen**: Ein GitHub-Release gilt nur noch nach seinem Tag (oder einem Wort direkt an der Versionsnummer) als Vorabversion – Seafile-Releases mit „Test …“ im Titel werden nicht mehr übersehen.
- **„Erschienen“ einer Linie ehrlich**: Die Spalte zeigt nur noch das Datum der ersten Version einer Linie, wenn die Quelle es kennt – sonst „unbekannt“ statt des Tages, an dem Cobe News die Linie zuerst sah.

### Sicherheit
- **Basis-Images aktualisiert**: nginx 1.30.7 (behebt vier kritische Lücken im Proxy-Image), PostgreSQL-, Python- und Node-Image auf dem neuesten Stand samt Sicherheitsupdates von Debian (Kerberos-Bibliotheken) und Alpine (libxml2) – der Scan der Images ist ohne behebbaren hohen oder kritischen Befund.

### Betrieb
- **Neuer ausgehender Abruf für GitHub-Quellen**: `github.com/<owner>/<repo>.git/info/refs?service=git-upload-pack` (bis 16 MB, wöchentlich je gefolgtem GitHub-Produkt); für ServiceDesk Plus und ADSelfService Plus zusätzlich `www.manageengine.com`.
- Keine Migration. **Zurück auf 0.1.58** wie bei jedem Update (Images der Vorversion, Datenbank aus dem Backup vor dem Update).

## 0.1.58 – Anmeldung mit Microsoft über lange Links

### Verbessert
- **Links nach der Anmeldung**: Ein neuer Browser-Check (`frontend/e2e/drawer-after-signin.mjs`) öffnet jede Art von Link aus Benachrichtigungen, Mails, Chats und dem Kalender im abgemeldeten Zustand – Meldung, mehrere Meldungen, Produkt, Versionen, Änderungen, beobachtete CVE – und prüft nach der Anmeldung mit Passwort und Code und nach dem Neuladen wie bei Entra ID: die Adresse bleibt, die Schublade liegt bedienbar über der Abdunklung.

### Fixes
- **Anmeldung mit Microsoft über lange Links**: Ein Link, der mehrere Meldungen öffnet („Cobe News öffnen“ in Mail, Teams, Slack, Discord, Telegram oder Webhook), war ab etwa acht Meldungen zu lang für die Anmeldung mit Entra ID – sie brach mit einem Fehler ab. Jetzt landet man nach der Anmeldung genau dort; ein noch längerer Link führt auf die Startseite, statt die Anmeldung zu verhindern. Der mitgelieferte Proxy nimmt dafür größere Antwort-Header an (sonst 502).

### Betrieb
- Keine Migration. **Zurück auf 0.1.57** wie bei jedem Update (Images der Vorversion, Datenbank aus dem Backup vor dem Update).

## 0.1.57 – Schwere nach Hersteller, Palo-Alto-Bewertung, PostgreSQL 18.7

### Verbessert
- **Hersteller zählt**: Schwere und CVSS eines Befunds kommen aus dem Hinweis des Herstellers und der Bewertung des CNA je CVE; die eigene Analyse der NVD, das BSI-Dokument und die CISA springen nur für eine CVE ein, die der Hersteller nicht bewertet. Weicht die NVD ab, steht ihr Wert daneben („CVSS 3.1 · NVD 8.8“, Erklärung beim Darüberfahren) – am Befund und in den Details aus der Quelle. „CVE beobachten“ nennt dieselbe Schwere. Handbuch: „Welche Bewertung zählt“.
- **Basiswert daneben**: Bei Palo Alto zeigen Treffer und Details neben der Bewertung den reinen Basiswert („CVSS 6.6 · Basis 8.7“), mit Erklärung beim Darüberfahren; das Handbuch nennt die Regel.
- **Stille Neubewertung beim Update**: Gespeicherte Hinweise von Palo Alto und aus der NVD werden nach dem Update einmal vollständig neu abgerufen und still neu eingestuft – in beide Richtungen: keine Revision, keine Benachrichtigung, kein „Jetzt höher eingestuft“, Bestätigungen bleiben stehen. Spätere Änderungen durch den Hersteller werden wie gewohnt gemeldet.
- **Gesundheit aktuell**: Nach Änderungen in den News- oder Vendor-News-Einstellungen (Quelle an/aus, hinzugefügt, entfernt, abgerufen; einem Produkt folgen) lädt die Gesundheitsansicht sofort neu statt bis zu 5 Minuten den alten Stand zu zeigen.
- **Teams ein- und ausschalten**: „Meine Produkte“ (persönliche Benachrichtigungen) und „Mein Team“ in Vendor News zeigen den neuen Stand sofort statt bis zu 30 Sekunden später.
- **Neues Team**: Nach „Team anlegen“ öffnet sich das Team sofort, ohne auf die Liste zu warten.
- **EPSS**: Ein Wert, den FIRST nicht mehr liefert oder der nach 30 Tagen entfernt wird, verschwindet sofort aus den Treffern. Vorher blieb der alte Wert eine Weile stehen.
- **OSV**: Eine CVE, deren Datensatz nicht gespeichert werden konnte, wird in der nächsten Runde erneut gefragt, nicht erst nach 1–7 Tagen (nach drei Fehlversuchen im üblichen Abstand).
- **Teams**: Eine Gruppe, die während des Ladens entfernt wird, bringt niemanden mehr ins Team – kein neues Konto, keine Willkommens-Mail.
- **Eigene Security-Meldungen bei vielen Personen**: Eine Runde liest Abwesenheiten und Stummschaltungen einmal für alle und schreibt Reservierungen und Ergebnisse gesammelt statt Person für Person – rund 550 statt 3000 Datenbankabfragen je Runde mit 500 Empfänger-Wegen, etwa viermal schneller. Wer was bekommt, bleibt gleich; schlägt das gesammelte Schreiben fehl, geht es wie bisher Person für Person weiter.

### Fixes
- **Palo-Alto-Bewertung**: Vendor News und die Details aus der Quelle übernehmen jetzt Palo Altos eigene Bewertung (CVSS-BT, also mit der Bedrohungslage, wie auf der Seite von Palo Alto, im RSS-Titel und bei cve.org/NVD) statt des reinen CVSS-4.0-Basiswerts – CVE-2026-0331 ist MEDIUM 6.6 statt HIGH 8.7, CVE-2026-0328 LOW 2.7 statt HIGH 7.0. Auch der CVE-Datensatz (cvelistV5) zählt nach dem Threat-Score, und für die CVEs eines Herstellerhinweises zählt der Hinweis selbst vor jedem CVE-Datensatz.
- **Schwere nach Hersteller (NVD)**: Ein NVD-Eintrag wird nach der Bewertung des CNA eingestuft – wie auf cve.org und der Seite des Herstellers –, nicht mehr nach der eigenen Analyse der NVD: GitLab CVE-2025-2938 ist niedrig (3.1) statt hoch (NVD 8.8), CVE-2020-13276 hoch (7.4) statt mittel (NVD 4.3). Die NVD-Bewertung gilt nur noch, wo der CNA keine gibt, die der CISA (ADP) zuletzt; von mehreren Bewertungen derselben CVSS-Version zählt die höchste – auch in der CVE-Liste (cvelistV5).
- **BSI-Hinweise ohne eigenen CVSS**: Ein CSAF-Dokument ohne eigene Bewertung (die WID-Hinweise des BSI haben keine) übernahm den höchsten NVD-Wert seiner ersten CVEs – „GitLab: Mehrere Schwachstellen“ mit 11 CVEs stand für jede auf 8.7 hoch, CVE-2026-10518 ist 4.3. Jetzt zählt die Bewertung des Herstellers je CVE; CVEs, die nur aus einem BSI-Hinweis bekannt sind, holt Vendor News dafür aus der CVE-Liste nach. Die Schwere des Dokuments gilt nur noch, wo niemand sonst bewertet.
- **Versionsbereiche in Worten oder mit Bindestrich**: „8.0.0-8.0.37“, „2.0 to 2.4“ oder „1.0 - 1.5“ in CSAF-Dokumenten (vor allem beim BSI) gelten jetzt als Bereich mit beiden Enden. Vorher wurden sie als eine einzige Version gelesen, und MySQL 8.0.20 war laut WID-SEC-W-2026-4081 fälschlich „nicht betroffen“. Text drumherum („1.0 and later“) wird nie mehr als Version gelesen.
- **Siemens-Versionen mit „V“**: ältere Siemens-Advisories („< V3.1“, „vers:all/<V6.24“, „V15, V15.1, V16 and V17“) werden gelesen. Vorher bekam das Produkt daraus gar keine Bewertung.
- **Liste und Bereich gemischt**: „neuer als alle genannten“ beachtet auch die Enden der Bereiche. Eine Version in einer Lücke ist nicht mehr fälschlich „nicht betroffen“.
- **Team-Produkte speichern**: Produkte und „Wer bekommt was?“ werden in einem Schritt gespeichert – alles oder nichts. Bisher blieb bei einem Fehler in der Zuteilung die Hälfte des Formulars gespeichert.
- **Gelöschtes Team per Link**: Ein Link auf ein gelöschtes Team zeigt „Team nicht gefunden“ mit dem Weg zurück zur Liste statt eines endlosen Ladekreises.
- **Personensuche in der Zuteilung**: Kann die Mitgliederliste nicht geladen werden, steht eine Meldung mit „Erneut versuchen“ da statt eines endlosen Ladekreises.

### Sicherheit
- **Eigener Teams-Webhook über den Proxy**: Mit `HTTPS_PROXY` prüft der Server die Adresse des persönlichen Teams-Webhooks jetzt selbst, soweit er den Namen auflösen kann. Eine private Adresse ist „Ziel nicht erlaubt“, wie ohne Proxy. Ohne eigenes DNS geht der Weg weiter über den Proxy.
- **PostgreSQL 18.7**: Das Datenbank-Image wechselt von 18.6 auf 18.7 (Digest festgeschrieben). 18.7 behebt unter anderem einen Fehler in GIN-Indizes, durch den Suchen nach einem abgebrochenen Seiten-Split Zeilen übersehen konnten; Migration 0049 baut die GIN-Indizes der App deshalb einmal neu auf.

### Betrieb
- **Migrationen 0047 bis 0049**: 0047 lässt jede Palo-Alto-Abfrage einmal vollständig neu laufen und die Details der Palo-Alto-Meldungen neu holen; 0048 lässt jede NVD-CPE-Abfrage einmal vollständig laufen (wie der wöchentliche Vollabruf) und setzt die Bewertung gespeicherter BSI-Hinweise zurück; 0049 baut die GIN-Indizes neu auf (Sekunden, beim Start). Keine neuen Tabellen. Die ersten Abrufrunden nach dem Update dauern dadurch länger und fragen NVD und Palo Alto mehr als sonst. **Zurück auf 0.1.56** wie bei jedem Update (Images der Vorversion, Datenbank aus dem Backup vor dem Update).
- **Suchindex des Audit-Logs**: Er gehört der Audit-Rolle, die Migration darf ihn nicht anfassen. Wer ihn trotzdem neu aufbauen will: `docker compose exec db psql -U cobe_news cobe_news -c 'REINDEX INDEX ix_audit_log_search'` (siehe `docs/BETRIEB.md`, PostgreSQL).

## 0.1.56 – Treffer bestätigen, Gerät merken, Push mit Produkt

### Neu
- **Treffer bestätigen**: Ein Treffer in Vendor News lässt sich bestätigen – „Nicht betroffen“ (etwa: die betroffene Funktion ist nicht aktiv), „Maßnahme umgesetzt“ oder „Risiko akzeptiert“, mit einer kurzen Begründung (bei „Risiko akzeptiert“ Pflicht). Die Bestätigung gilt für alle: Der Treffer zählt nicht mehr als offen (Karten, Zähler, Seitenleiste, Wochenrückblick, API) und löst keine Benachrichtigung mehr aus – weder über Regeln noch persönlich. Er bleibt sichtbar, abgeblendet mit „Bestätigt · Nicht betroffen“ und wer, wann, warum; „Bestätigte zeigen“ in der Übersicht. Bestätigen und aufheben dürfen Admins und – mit eingeschalteten Teams – das Team, dem das Produkt zugeordnet ist. Anders als Stummschalten (nur für dich, auf Zeit) ist es gemeinsam und dauerhaft.
- **Bestätigung erlischt von selbst**, wenn sich der Treffer wesentlich ändert: jetzt ausgenutzt, höher eingestuft, neue CVEs, eine eingetragene Version wird (sicherer) als betroffen bewertet, die Meldung zurückgezogen. Die Benachrichtigung dazu sagt „Bestätigung aufgehoben: …“. Eine neue Fix-Version allein ändert nichts.
- **Zweiten Faktor auf dem Gerät merken**: Ist der Schalter unter *Einstellungen → Anmeldung → Zweiter Faktor* an, kann man beim Code „Auf diesem Gerät merken“ wählen – bis zum Ende der Sitzungsdauer oder 1, 7 bzw. 30 Tage. Danach fragt dieser Browser nur noch das Passwort. **Ab Werk aus**; für Admins nur mit eigenem Schalter, für das Notfallkonto nie. Gemerkte Geräte stehen unter *Meine Sitzungen* (einzeln oder alle vergessen), Admins können sie für eine Person vergessen. Sie verfallen bei einem neuen Passwort oder zweiten Faktor, einer Rollenänderung, Sperre und „Alle Sitzungen beenden“. Heikle Admin-Aktionen fragen den Code weiter ab.
- **„Unsere Produkte (aus Vendor News)“ unter Systeme**: Statt jedes Produkt einzeln zu wählen, steht ganz oben in der Auswahl ein eigener Eintrag für alle Produkte, denen Cobe News in Vendor News folgt – in Regeln (mit Probelauf), im Systeme-Filter der News (auch in gespeicherten Ansichten, Chip „Systeme: Unsere Produkte ×“), bei den Desktop-Benachrichtigungen und den Security-Meldungen per E-Mail/Teams. Es gilt immer die aktuelle Liste: Ein später gefolgtes Produkt zählt für Meldungen ab dann (ältere kommen nicht nachträglich), ein nicht mehr gefolgtes zählt nicht mehr. „Treffer“ nennt das Produkt („Treffer: PAN-OS“). Folgt ihr keinem Produkt, passt nichts.
- **Release-Daten auch ohne endoflife.date**: Für Produkte, die endoflife.date nicht kennt, holt Vendor News Versionen aus den GitHub-Releases des Projekts oder von der Release-Notes-Seite des Herstellers. Unter „Versionen“ erscheinen dann die Release-Linien mit der neuesten Version, „Neue Version verfügbar“ und „Neuere Linie nötig“ funktionieren wie gewohnt, darunter steht die Quelle mit dem letzten Abruf („Quelle: GitHub-Releases portainer/portainer, abgerufen vor …“). Ein Support-Ende kennen diese Quellen nicht – dort steht „Support-Ende unbekannt“. Neu mit Release-Daten: Passwork (Release Notes auf passwork.pro, nur der Server), Portainer (mit LTS-Linien), BookStack, BloodHound CE, LibreNMS, Wazuh Manager und Agent, dazu Vaultwarden, Gitea, NetBox, Uptime Kuma, n8n, Semaphore UI, Velociraptor, Passbolt, GLPI, Wiki.js, TeamPass, Security Onion, Apache Guacamole, Oxidized Web, Bitwarden Server und Zammad. Abgerufen wird einmal am Tag und nur für gefolgte Produkte; beim ersten Abruf gibt es keine Meldungen für schon erschienene Versionen.

### Verbessert
- **Push und Desktop-Benachrichtigungen sagen, worum es geht**: Unter dem Titel stehen Schwere (mit CVSS, wenn bekannt), „ausgenutzt“, die Produkte und die Quelle – „Kritisch (CVSS 9.2) · ausgenutzt · PAN-OS, Prisma Cloud · BSI“. Eine Meldung ohne eigene Schwere zeigt keine (bisher „Info“). Sammel-Benachrichtigungen nennen die höchste Schwere und die Produkte, auch bei „Hersteller-News meiner Produkte“.
- **Quellen in Regeln und eigenen Benachrichtigungen**: Der Hinweis sagt jetzt „Leer = alle eingeschalteten Quellen“ – so war es schon immer gemeint.
- **BloodHound (Community Edition) ohne falsche CPE**: Der Katalog nannte die CPE des alten BloodHound (bis 4.x, letzte CVE 2021) – daher „seit 68 Monaten keine CVE-Daten“. Die CVEs von BloodHound CE haben in der NVD noch keine CPE; sie kommen über die Angaben der CNAs (SpecterOps / BloodHound) und die NVD-Stichwortsuche. Die Katalog-Pflege warnt bei einem Produkt ohne CPE nicht mehr, wenn der Katalog solche CNA-Angaben kennt.
- **Links in Regel-Nachrichten führen zur Stelle**: Mail, Teams, Slack, Webhook und „Cobe News öffnen“ öffnen bei Hersteller-News direkt den Treffer, bei neuen Versionen und Support-Ende den Reiter „Versionen“, bei geänderten Advisories „Änderungen“ – bisher nur das Produkt.
- **Schwachstellen-Reiter ohne Treffer**: Betrifft keine Schwachstelle eure Versionen, sagt das Fenster das jetzt („Keine Schwachstelle betrifft eure Version“ mit der Zahl der nicht betroffenen) statt „Für dieses Produkt liegt (noch) nichts vor“.
- **Wichtigstes zuerst**: Push und Desktop-Benachrichtigungen zeigen kritische und ausgenutzte Meldungen einzeln vor den übrigen; die Sammel-Benachrichtigung nennt die höchste Schwere aller Meldungen der Runde, auch der nicht einzeln gezeigten.
- **Katalog-Pflege prüft die Release-Quellen**: nicht abrufbar, Muster findet keine Version mehr oder seit 18 Monaten keine neue Version – dann „Katalogeintrag braucht Pflege“. Fehler stehen auch in der Quellen-Gesundheit („Release-Quellen“).

### Fixes
- **Fenster abgedunkelt**: Wurde ein Produkt-Fenster (oder ein Dialog) kurz nach dem Schließen wieder geöffnet, lag die Abdunklung über dem Fenster statt darunter und schluckte jeden Klick. Abdunklung und Fenster werden jetzt gemeinsam eingehängt.
- **Ein fehlerhaftes Produkt blockiert Vendor News nicht mehr**: Scheiterte die Auswertung eines Produkts, wurden alle danach gefolgten Produkte in jeder Runde übersprungen (und die beobachteten CVEs gleich mit); der eigentliche Fehler ging dabei verloren. Jetzt wird nur dieses Produkt übersprungen und der Fehler protokolliert.
- **Abwesenheit mit Vertretung**: Konnte die Vertretung eine Nachricht auf keinem ihrer Wege empfangen (Weg vom Admin nicht erlaubt, erst später eingeschaltet, kein Browser angemeldet, keine Adresse), kam sie bei niemandem an – jetzt behält sie die abwesende Person.
- **„Gesammelt um HH:MM“** bei Security-Meldungen: Kam zur Sammelzeit nichts, ging eine spätere Meldung sofort raus statt zur nächsten Sammelzeit.
- **Wochenrückblick bei Mailserver-Ausfall**: Fehlversuche kommen mit wachsender Pause statt im Minutentakt (vorher war nach fünf Minuten Schluss); ein Fehler bei einem Team hält die anderen nicht mehr auf.
- **Security-Meldungen**: Ein Fehler bei einer Person nimmt den anderen ihre Nachrichten nicht mehr weg.
- **Persönliche Benachrichtigungen bei vielen Bestätigungen** sind schnell (vorher bei großen Teams und vielen bestätigten Treffern bis zu 18 s pro Runde).
- **Zahl der eingebauten Quellen**: Handbuch und README nannten 46, es sind 44.
- **Web Push für viele Browser** in einem Bruchteil der Zeit (gleiche Auswahl: eine Abfrage statt vier je Browser).

### Sicherheit
- **Passwort ändern verlangt den Code**, wenn TOTP eingerichtet ist – auch eine Sitzung über ein gemerktes Gerät kann so niemanden aussperren. Eine Kalender-Adresse aus so einer Sitzung braucht eine erneute Bestätigung.
- **Konto wieder einschalten** fragt immer nach Bestätigung; ein Verzeichnis-Konto, das ein Admin abgeschaltet hatte, geht an die Synchronisation zurück, eines, das die Synchronisation abgeschaltet hat, bleibt aus (wie bei „Sperren“).
- **Wiederherstellen** (`cli restore`) beendet danach alle Sitzungen und vergisst gemerkte Geräte aus der Zeit des Backups; als PostgreSQL-Superuser verweigert es den Lauf (`--allow-superuser` für eine eigene Datenbank ohne eigene Rolle).
- **AD/LDAP**: Die Adresse, mit der die Verbindung tatsächlich steht, wird vor StartTLS und Anmeldung geprüft (kein Umweg über einen DNS-Wechsel auf ein internes Ziel).
- **Datenbank-Image**: Die Umbauten älterer Installationen laufen mit den Rechten der App-Rolle, die Vorprüfung erkennt mehr eingeschleuste Datenbank-Objekte.
- **Log und Export**: Steuerzeichen in angefragten Pfaden erscheinen im Log als „?“; der CSV-Export entschärft auch Formeln nach einem Trennzeichen.
- **Gemerkte Geräte**: Nach einem Passwort-Rehash bleiben alle gültigen Geräte gültig; „Alle Geräte vergessen“ löscht das Geräte-Cookie nur, wenn es zum eigenen Konto gehört.

### Betrieb
- **Neue ausgehende Hosts** für gefolgte Produkte mit Release-Quelle: `github.com` (Releases-Feed, ohne Token) und Herstellerseiten wie `passwork.pro` – bei einer Egress-Freigabe ergänzen. Die Release-Daten liegen in `./data/vendor_releases.json` (fehlt die Datei, holt der nächste Abruf sie neu).
- **Migrationen 0043 bis 0046**: drei neue Tabellen (`vendor_confirms`, `remembered_devices`, `vendor_confirm_records` – welche Datensätze eine Bestätigung umfasst) und eine Spalte `vendor_follows.enabled_at` (seit wann einem Produkt gefolgt wird – bestehende bekommen ihr Anlagedatum); bestehende Daten ändern sich sonst nicht. **Zurück auf 0.1.55** wie bei jedem Update (Images der Vorversion, Datenbank aus dem Backup vor dem Update).

## 0.1.55 – Images ohne behebbare Scanner-Befunde, Scan im Release

### Neu
- **Scan im Release**: Die Release-Pipeline scannt die drei Images (App, Datenbank, Proxy) für amd64 und arm64 mit Trivy – nach dem Build, vor dem Signieren, genau die Digests, die danach getaggt werden. Ein hoher oder kritischer Befund, für den es eine korrigierte Version gibt, stoppt den Release (nichts signiert, kein Tag). Trivy in fester Version, das Archiv per Prüfsumme geprüft, ohne fremde Action.
- **`scripts/scan-images.sh`**: derselbe Scan lokal – der lokale Build (`cobe-news:latest`, `-db`, `-proxy`), die veröffentlichten Images einer Version (`scripts/scan-images.sh 0.1.55`) oder beliebige Images. Ohne installiertes Trivy holt es Trivys offizielles Image (gleiche Version, per Digest festgeschrieben), die Schwachstellen-Datenbank bleibt in einem Volume. Die geprüften Images werden nur gelesen, nie nach Docker geholt oder getaggt; `trivy.yaml`, `.trivyignore` und `TRIVY_*`-Einstellungen schwächen die Prüfung nicht. Bericht in `trivy-reports/`, Exit-Code 1 bei einem behebbaren hohen oder kritischen Befund.
- **`docs/SICHERHEIT-SCANS.md`**: Was der Release zusichert, warum Befunde ohne Korrektur im Debian-Basis-Image bleiben (mit Debians Einstufung je CVE), wie man selbst scannt – auf den Digest, den cosign geprüft hat.

### Fixes
- **App-Image ohne pip**: pip wird nach dem Installieren der Abhängigkeiten entfernt – mit ihm seine mitgelieferten Bibliotheken, die Scanner als verwundbar meldeten (msgpack 1.1.2: CVE-2026-114613, GHSA-6v7p-g79w-8964; urllib3 2.7.0: CVE-2026-97687, CVE-2026-97688, CVE-2026-97689; setuptools 70.3.0: CVE-2025-47273, CVE-2026-59890, GHSA-xmj3-9gf7-h52w). Die App nutzte keine davon; zur Laufzeit braucht sie kein pip.
- **Sicherheits-Updates beim Bauen**: `apt-get upgrade` im App-Image (u. a. apt/libapt-pkg7.0 3.0.4: CVE-2026-109518; zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1: CVE-2026-76844, CVE-2026-85091, CVE-2026-27171), `apk upgrade` in Datenbank und Proxy (u. a. brotli, curl, libexpat).
- **Datenbank-Image ohne gosu**: Der Wechsel zum Benutzer `postgres` beim Start läuft über `su-exec` aus Alpine – das `gosu` des PostgreSQL-Images ist mit Go 1.24.6 gebaut, dessen Standardbibliothek 1 kritische und 25 hohe CVEs mitbrachte. Ablauf, Rechte und Signale bleiben gleich.
- **Basis-Images aktuell**: `python:3.13-slim`, `node:24-slim`, `postgres:18-alpine` und `nginx:1.30-alpine` auf den Digest vom 9. November 2026 (weiter per Digest festgeschrieben).

### Betrieb
- **Scan-Ergebnis** (Trivy 0.76.2, Datenbank vom 9. November 2026): App 0 kritisch, 50 hoch, 90 mittel, 89 niedrig – alle ohne Korrektur in Debian 13 (trixie), Debian stuft sie als geringes Risiko ohne Sicherheitsmeldung ein, die Korrektur kommt mit einer späteren Zwischenversion; davor (0.1.54) 0 / 59 / 93 / 90, davon 13 mit Korrektur. Datenbank 0 Befunde (davor 2 kritisch, 26 hoch, alle behebbar), Proxy 0 (davor 1 kritisch, 6 hoch). Einzelheiten: `docs/SICHERHEIT-SCANS.md`.
- **Basis-Images zu jedem Release** auf den aktuellen Digest ihres Tags (`docs/BETRIEB.md`, Entwicklung, Basis-Images); eine neue Trivy-Version wird mit der signierten Prüfsummenliste ihres Releases eingetragen (`docs/BETRIEB.md`, Release).
- Keine Migration, keine neue Einstellung. **Zurück auf 0.1.54** wie bei jedem Update (Images der Vorversion).

## 0.1.54 – Systeme und Schlagwörter für alle, Security-Meldungen per E-Mail oder Teams, aufgeräumter Katalog

### Neu
- **„Nur Palo Alto, nur Kritisch“ für jede Person, nicht nur für Admins**: Die Filter der Regeln aus 0.1.53 gibt es jetzt auch außerhalb von *Kanäle & Regeln* – dieselbe Auswahl (nach Hersteller gruppiert, mit Suche, „Alle Produkte von …“ oder einzelne Produkte), derselbe Abgleich.
- **News: Filter „Systeme“ und „Ohne“**: In der Filterzeile – nur Meldungen zu bestimmten Herstellern oder Produkten, und Meldungen mit bestimmten Wörtern ausblenden (ganze Wörter in Titel oder Teaser, reiner Text, höchstens 30). Jede Wahl steht als Chip unter der Filterzeile („Systeme: PAN-OS ×“, „Ohne: Webinar ×“), in der Adresse, in gespeicherten Ansichten und im Filter, den sich der Browser merkt; „Alle als gelesen“ und „Filter zurücksetzen“ wirken mit. Anders als bei einer Regel zählt in der Liste auch, was eine Meldung erst durch eine Neuberechnung bekommen hat – die Liste zeigt, was ein System betrifft, und verschickt nichts.
- **Security-Meldungen per E-Mail oder Teams – für jede Person**: *Einstellungen → Benachrichtigungen → Security-Meldungen*: Security-Meldungen nach eigener Auswahl (Schwere, Quellen, Themen, Systeme, Schlagwörter, „Nicht anzeigen, wenn enthalten“) an die eigene E-Mail-Adresse oder den eigenen Teams-Workflows-Webhook, mit „Treffer: PAN-OS“. Wie eine Regel kommt eine Meldung auch dann, wenn sie erst später passt (höher eingestuft, Details nennen das System, neues Thema wie „Aktiv ausgenutzt“, frisch von einer weiteren Quelle) – höchstens eine Woche nach ihrem Eintreffen. Nur Neues ab dem Einschalten, jede Meldung höchstens einmal pro Weg; nach dem Erweitern der Auswahl kommt Älteres nur durch eine eigene Änderung danach. Höchstens eine Nachricht alle 15 Minuten, bis zu drei Meldungen einzeln, mehr als Sammelnachricht. Ruhezeiten und Sammelzeit gelten, während einer Abwesenheit kommt nichts, stummgeschaltete CVEs nicht. **Ab Werk aus**: Ein Admin erlaubt es unter *Einstellungen → Teams* („Security-Meldungen nach eigener Auswahl“) auf den Wegen E-Mail und Microsoft Teams. Ausschalten und die Auswahl ändern geht auch, solange der Admin es aus hat. Die Teams-Adresse gilt für Security-Meldungen und Hersteller-News meiner Produkte gemeinsam: Entfernen schaltet Teams in beiden aus.
- **Desktop-Benachrichtigungen: Systeme, Schlagwörter und „Nicht anzeigen, wenn enthalten“**: wie bei einer Regel, für den offenen Tab und Push bei geschlossenem Tab, gefiltert auf dem Server; die Benachrichtigung sagt, warum sie kommt („Kritisch · heise online · Treffer: PAN-OS“).
- **Hersteller-News meiner Produkte: „Nur diese Systeme“**: Hersteller oder Produkte aus den eigenen Produkten wählen – dann kommen per E-Mail, Desktop-Push und Teams nur deren Hersteller-News. Leer: alle eigenen Produkte, wie bisher. Beobachtete CVEs kommen immer.
- **Katalog: neue Produkte**: AMD EPYC und AMD Ryzen (Plattform-Firmware, erkannt an AMDs CVE-Einträgen je Baureihe; der Fix steckt im BIOS des Server- bzw. Board-Herstellers), Microsoft **Exchange Online** und **Entra ID** als Cloud-Dienste, Brocade Fabric OS, CrushFTP, Cleo Harmony / VLTrader / LexiCom, Gladinet CentreStack / Triofox und n8n. „AMD warnt …“ nennt AMD.

### Verbessert
- **Ein Hersteller, eine Schreibweise**: „IBM“ statt auch „Ibm“, „Red Hat“ statt auch „Redhat“ und „Red“, „SUSE“, „Apache Software Foundation“, „LANCOM Systems“, „Nagios Enterprises“, „PostgreSQL“ … Produkte von endoflife.date hatten als Hersteller das erste Wort ihres Namens („Red“, „Cloud“, „Internet“, „Azure“) oder den Hersteller ihrer CPE („Djangoproject“, „Linuxfoundation“) – jetzt ihren richtigen (rund 230 Einträge).
- **Marken und Eigentümer**: Dockge gehört zu Louis Lam, PingCastle zu Netwrix, Velociraptor zu Rapid7, LogRhythm zu Exabeam, K3s und Rancher zu SUSE, Duo zu Cisco, Kemp zu Progress. Eigene Marken bleiben eigene Hersteller: „Broadcom (VMware)“, „Broadcom (Symantec)“, „Broadcom (Spring)“, „Broadcom (RabbitMQ)“, „Progress (Chef)“, „Splunk (Cisco)“ – „VMware (alle Produkte)“ umfasst kein Symantec. Citrix ist „Cloud Software Group (Citrix)“, auch Citrix Virtual Apps and Desktops.
- **Linux-Kernel**: Kernel und KVM gehören zur „Linux Kernel Organization“, die Projekte der Linux Foundation (containerd, Harbor, Jaeger, Longhorn, Vitess, Yocto, Valkey) zur „The Linux Foundation“; „Linux“ allein, ein gewöhnliches Wort, nennt keinen Hersteller mehr.
- **Nennungen ohne neue Fehltreffer**: „Weekly Recap“ ist keine Meldung über Jenkins Weekly, „satellite communications“ keine über Red Hat Satellite, „valve controls“ nennt nicht Valve, „Meta-Studie“ nicht Meta, „BCDR-Plan“ nicht Datto; Valve, Meta und Symantec zählen im Zusammenhang einer Sicherheitsmeldung oder mit ihrem Produkt, Forschungsberichte („Symantec researchers uncover …“) nicht. „SaltStack“ wird erkannt, und zwei Namen nach einer Präposition zählen beide („Lücke in Exchange Online und Exchange Server“).
- **Namen**: „Jenkins Weekly“, „Datto BCDR (SIRIS, ALTO)“, „Okta Workforce Identity Cloud“; Helm erkennt „Helm chart(s)“.
- **Screenreader**: Die Auswahlfelder „Themen“, „Systeme“ und „Teams“ tragen den Namen ihres Feldes.
- **Ein Filter, eine Umsetzung**: Regeln, News-Liste, Desktop-Benachrichtigungen, Hersteller-News und Security-Meldungen prüfen Systeme und Wörter mit demselben Code. Das Verhalten der Regeln ändert sich nicht.

### Fixes
- **CNA-Erkennung**: Die CVE-Einträge von Brocade, Symantec und Citrix gelten als Wort des Herstellers; „GNU C Library“ in `cnas.yaml` zeigte auf CFEngine.

### Betrieb
- **Migrationen 0040 bis 0042**: `person_notify.systems` (0040), Regeln und persönliche Auswahl ziehen mit dem Katalog um (0041), neue Tabellen `person_news` und `person_news_sent` (0042, was an wen ging – nach acht Tagen aufgeräumt). Nur neue Spalten und Tabellen bzw. Datenzeilen weniger Regeln, kein Umschreiben großer Tabellen.
- **Migration 0041 im Einzelnen**: Regeln, Desktop-Auswahl, „Hersteller-News meiner Produkte“ und gespeicherte News-Ansichten, die einen Hersteller unter einer alten Schreibweise wählen, ziehen mit – auf die neue Schreibweise („Nagios“ → „Nagios Enterprises“, „Broadcom“ → „Broadcom (Symantec)“) oder, wo der Katalog die Produkte jetzt einem größeren Hersteller zuordnet, auf genau diese Produkte („Azure“ → die drei Azure-Dienste, nicht ganz Microsoft). Keine Wahl wird enger („Progress“ behält Chef). Gespeicherte Ansichten ändern nur `system=`, der Rest der Adresse bleibt Zeichen für Zeichen; die Version einer Regel steigt.
- **Katalog 2026.11.06-3**, Abgleich-Version 5: Die Systeme der gespeicherten Meldungen werden nach dem Update einmal neu berechnet, leise – ältere Meldungen werden dadurch nicht verschickt.
- **Hintergrundrunde**: neuer Schritt „personal news“ – je Runde höchstens 500 Person-Wege, wer am längsten nicht dran war zuerst; wer gerade wartet (Ruhezeit, 15-Minuten-Abstand, Pause nach Fehler), hält niemanden auf.
- **News „Ohne“, gemessen** bei 30 000 Meldungen: erste Seite mit allen Zahlen rund 36 ms, mit einem Wort rund 105 ms, mit drei Wörtern rund 180 ms.
- **API**: `GET /api/news` und `POST /api/news/read-all` nehmen `system=v:<Hersteller>` / `system=p:<Produkt>` (höchstens 50) und `without=<Wort>`; `GET`/`PUT /api/me/desktop` kennen `systems`, `keywords`, `exclude`; `/api/news/recent?mine=true` liefert `hits`; `GET`/`PUT /api/me/vendor-notify` kennen `systems`; neu `GET`/`PUT /api/me/news-notify`; `GET`/`PUT /api/admin/teams/settings` kennen `personal_news`.
- **Image-Build ohne Download von postgresql.org**: Der Signaturschlüssel des PostgreSQL-Repositorys liegt im Repository (`keys/`, Prüfsumme geprüft) – eine zurückgesetzte Verbindung hatte den ersten Build-Versuch von 0.1.53 abgebrochen.
- **Zurück auf 0.1.53** über die Sicherung von vor dem Update.

## 0.1.53 – Regeln nach Systemen und Schlagwörtern, zuverlässigere Benachrichtigungen

### Neu
- **Regeln: Systeme, Schlagwörter und „Nicht senden, wenn enthalten“**: „Nur Palo Alto, nur Kritisch“ ist jetzt eine Regel. **Systeme** kommen aus dem ganzen Katalog, nicht nur aus gefolgten Produkten: ein Hersteller („Alle Produkte von Palo Alto Networks“ – auch Produkte, die der Katalog später dazubekommt) oder einzelne Produkte („PAN-OS“), in einer Auswahl mit Suche, nach Hersteller gruppiert. Eine Meldung passt, wenn ihre Details aus der Quelle das Produkt betreffen (CSAF, NVD-CPE, CVE-Eintrag – „nicht betroffen“ zählt nicht) oder Titel bzw. Teaser Produkt oder Hersteller nennen. **Schlagwörter**: eigene Wörter als Chips (Enter oder Komma), ganze Wörter in Titel oder Teaser, Groß-/Kleinschreibung egal, reiner Text. Systeme oder Schlagwörter – eines genügt, zusammen mit Schwere, Quellen, Themen und Teams. **Nicht senden, wenn enthalten**: Steht ein solches Wort in Titel oder Teaser, sendet die Regel die Meldung nie. Systeme gelten auch für Vendor-News-Ereignisse (über ihr Produkt), Schlagwörter und Ausschluss nur für Meldungen.
- **Ein Hersteller ist einer**: Schreibt der Katalog einen Hersteller verschieden – „VMware“ und „Broadcom (VMware)“ (ESXi, vCenter, Aria, VCF …), „Apache“ und „Apache Software Foundation“, „LANCOM“ und „LANCOM Systems“, „Nagios“ und „Nagios Enterprises“ u. a. –, zeigt die Auswahl eine Gruppe, und „Alle Produkte“ umfasst alle. Ein Eigentümer in Klammern macht keinen: „CyberArk (Palo Alto Networks)“ gehört nicht zu Palo Alto Networks.
- **Nennungen mit Augenmaß**: Ein Produkt zählt auch ohne Hersteller davor („Chrome 130 schließt Lücken“), kurze Herstellernamen zählen, wo sie keine Abkürzung sind („SAP-Patchday“, IBM, HPE, AVM, AWS, F5), und bekannte Namen aus gewöhnlichen Wörtern zählen im Zusammenhang einer Sicherheitsmeldung („Exchange-Lücke“, „Kritische Lücke in Exchange“, „Outlook-Lücke“, „Zoom-Sicherheitslücke“, „Windows 11“, „Edge-Browser“) – „Teams of attackers“, „in exchange for“ oder „Die Expedition ins Darknet“ nicht. Ein Herstellername als Ort oder Begriff zählt nicht („Palo Alto city hall“, „PALO ALTO, Calif.“, „Threat Intel“, „BSI-Chef“), die Schlagwort-Liste am Ende eines Teasers auch nicht (golem.de: „(Security, PHP)“), „CISA“ allein ist kein Hersteller. Ein Name gehört einem Produkt: „PAN-OS“ ist nicht auch Panorama, „NGINX Plus“ nicht auch nginx; nennt eine Meldung nur den Hersteller („Zyxel warnt …“), passt sie auf „Alle Produkte“, nicht auf ein einzelnes.
- **Nachrichten sagen, warum sie kommen**: „Treffer: PAN-OS“ bzw. das Schlagwort in der Mail und in den Karten von Teams, Slack, Discord, Telegram, Mattermost, ntfy und Gotify; der Webhook bekommt das Feld `match`. Der Probelauf nennt den Treffer bei jeder Meldung.
- **Vendor News „Jetzt höher eingestuft“**: Wird eine schon gemeldete Schwachstelle später höher eingestuft – NVD hatte sie noch nicht bewertet („Awaiting Analysis“, als Info gespeichert) und gibt ihr Tage danach 9,8, oder der Hersteller stuft höher ein als NVD –, kommt einmal „Jetzt höher eingestuft: Kritisch (vorher Info): …“. Eine Regel nur für „Kritisch“ und „Hoch“ bekam solche Lücken bisher nie. Nur nach oben, je Stufe höchstens einmal; die erste Prüfung nach dem Update merkt sich die Einstufungen je Produkt nur. Eine Regel, die beide Stufen abdeckt, bekommt dabei eine zweite Nachricht zum selben Befund. In Vendor News ist der Befund danach wieder ungelesen.

### Verbessert
- **Details kommen später**: Eine Meldung, die erst durch nachgelieferte Details zu den Systemen einer Regel passt, kommt dann – einmal pro Kanal. Lernt der Katalog ein Produkt oder einen Namen dazu (Katalog-Update, erste Berechnung nach dem Update), verschickt das keine ältere Meldung.
- **Erweitern einer Regel**: Eine ältere Meldung kommt nach dem Erweitern nur, wenn sie sich genau in dem ändert, was erweitert wurde, und erst dadurch passt – in eine neu gewählte Schwere hochgestuft, frisch von einer neu gewählten Quelle gebracht, ein neu gewähltes Thema oder System durch ein eigenes Ereignis, ein neues Schlagwort im geänderten Titel. Nach „Kritisch“ → „Kritisch + Hoch“ kommt eine schon vorher hohe Meldung nicht, nur weil eine weitere Quelle sie bringt oder ihre Details eintreffen. Ein weiteres System, ein weiteres Schlagwort oder ein Ausschluss-Wort weniger gelten wie jede Erweiterung erst ab der Änderung.
- **Probelauf zeigt, was die Regel abdeckt**: auch Meldungen, die ein System oder Thema nur still bekommen haben (etwa bei der ersten Berechnung nach dem Update) – sonst zeigte „Palo Alto + Kritisch“ direkt nach dem Update nichts. Verschickt werden solche Meldungen nicht; der Probelauf sagt das.
- **Regel-Liste und Editor**: Die Zeile einer Regel nennt Quellen nur bei Security-Meldungen und Schweregrade nur, wo sie gelten – dazu kurz Systeme, Schlagwörter und Ausschluss. Der Editor zeigt und speichert nur, was für die gewählten Arten gilt (Speichern und Probelauf sehen dieselbe Regel); ausgeschaltete Quellen sind als „(aus)“ markiert, eine Regel nur mit ausgeschalteten Quellen bekommt eine Warnung; bei „Advisory geändert“ steht, dass die neue Schwere des Advisorys zählt. Die Suche in Auswahllisten findet, was jedes eingegebene Wort enthält – keine unscharfen Treffer mehr („vmware“ brachte ActiveMQ und TeamViewer).

### Fixes
- **Spät eingeschaltete Quelle**: Bringt eine Quelle beim ersten Abruf ältere Meldungen mit, die andere Quellen schon gespeichert haben („auch in“), bekommt eine Regel nur für diese Quelle sie nicht mehr – bisher konnte das eine Sammelnachricht wochenalter Meldungen sein. In der Liste stehen sie weiter unter ihrem Namen.
- **Höhere Einstufung durch eine weitere Quelle**: Bringt eine weitere Quelle dieselbe Meldung (gleiche Adresse oder gleicher Titel) frisch und stuft sie höher ein, übernimmt die Meldung die höhere Schwere – nur nach oben. Eine Regel „nur Kritisch“ bekam so eingestufte Meldungen bisher nicht.
- **Erweiterte Regel und spätere Höherstufung**: Wird eine ältere Meldung nach dem Erweitern einer Regel in eine neu gewählte Schwere hochgestuft, kommt sie jetzt – bisher nie, obwohl sie ohne die Erweiterung gekommen wäre.
- **„Ab jetzt“ ohne Lücke**: Eine neue oder wieder eingeschaltete Regel und ein neu hinzugefügter Kanal zählen nach der Reihenfolge des Eintreffens – eine Meldung aus einem Abruf, der beim Speichern gerade lief, ging bisher verloren. Vendor-News-Ereignisse tragen die Zeit, zu der ihr Produkt geprüft wurde, nicht den Beginn der Runde.
- **Quelle in Nachricht und Probelauf**: Bringt eine Regel mit gewählten Quellen eine Meldung, die zuerst bei einer anderen Quelle erschien, nennt die Nachricht die gewählte Quelle: „B (auch A)“ statt nur A.

### Betrieb
- **Migrationen 0038 und 0039**: nur neue Spalten mit festem Standardwert (kein Umschreiben großer Tabellen) – `news_items.changes`, `news_item_sources.fresh`/`carried_at`, `notify_rules.active_seq`, `notify_rule_channels.added_seq`; `notify_rules.systems`/`keywords`/`exclude`, `news_items.systems`/`quiet_systems` mit GIN-Index.
- **Systeme der gespeicherten Meldungen**: Nach dem Update berechnet ein Hintergrundschritt sie einmal in Blöcken von 500, leise (Stand in der Einstellung `news_systems`); danach nur, wenn sich Katalogfelder ändern, die der Abgleich liest. Bei sehr vielen Meldungen kann der erste Abruf nach dem Update dadurch einige Minuten später beginnen.
- **API**: `GET /api/vendor/catalog` nennt je Produkt seine Hersteller-Gruppe (`vendor_group`, `vendor_group_name`).
- **Zurück auf 0.1.52** über die Sicherung von vor dem Update (0.1.52 kennt die Migrationen 0038/0039 nicht).

## 0.1.52 – Freigabe für AD/Entra-Konten, Datenbank-Sperre für das Protokoll, Herkunft von CVE-Einträgen

### Neu
- **Freigabe für AD/Entra-Konten**: Einstellungen → Anmeldung, ganz oben: Schalter „Automatische Anmeldung über AD/Entra ID zulassen“ (Standard an – alles wie bisher). Aus: Neue AD-/Entra-Konten – vorab geladen, bei der Anmeldung entstanden oder von einem Team geladen – warten auf die Freigabe durch einen Admin („Wartet auf Freigabe“); auch der Aufstieg vom Leser zum Admin wartet („Aufstieg zum Admin wartet auf Freigabe“). Absenken und Ausschalten bleiben automatisch und sofort. Beim Ausschalten bleiben aktive Konten aktiv; beim Wiedereinschalten bleibt Wartendes wartend („Auch alle wartenden freigeben“ ist eine ausdrückliche Wahl).
- **Benutzer**: „Freigeben“ / „Ablehnen“ und „Aufstieg freigeben“ / „Bleibt Leser“ direkt in der Zeile, Filter „Wartet auf Freigabe“, Zahl an „Benutzer & Rollen“, solange etwas wartet.
- **Gruppenmitglieder vorab geladen**: Die Mitglieder aller zugeordneten Gruppen (AD/LDAP und Entra ID) stehen schon vor der ersten Anmeldung unter Benutzer („Noch nie angemeldet“, ohne Passwort und Sitzung) – geladen beim Hinzufügen oder Entfernen einer Zuordnung und stündlich.
- **Meldungen in der Seitenleiste (Admins)**: Über *Einstellungen* zeigt ein kleiner Kasten die drei neuesten Ereignisse der App – wer sich angemeldet hat (kurz hintereinander zu einer Zeile zusammengefasst), wer einem Produkt folgt oder eins hinzugefügt hat, wer auf Freigabe wartet (hervorgehoben), wer Konten angelegt, freigegeben, abgelehnt, deaktiviert oder zum Admin gemacht hat, eine zurückgespielte Sicherung. Die eigenen Aktionen stehen nicht darin. Ein Klick führt zum Produkt, zu *Benutzer & Rollen* (bei Wartenden gefiltert) oder ins Protokoll, gefiltert auf den Eintrag; eingeklappt bleibt eine Glocke mit Punkt, solange eine Freigabe wartet. Fragt jede Minute nach, nur solange der Tab sichtbar ist.

### Verbessert
- **Vendor News: Wer einen CVE-Eintrag geschrieben hat, zählt**: Die Angaben eines CVE-Eintrags gelten nur noch als Wort des Herstellers („laut Hersteller“), wenn der Hersteller ihn selbst geschrieben hat (die CNA des Eintrags – aus cvelistV5 `assignerShortName`, aus der NVD `sourceIdentifier`). Schreibt ihn jemand anderes – GitHubs Advisory-Datenbank, VulDB, MITRE, HackerOne, Wordfence, Patchstack, ein CERT –, steht „laut GitHub (nicht der Hersteller)“ …, und sein „nicht betroffen“ wiegt nie mehr schwerer als das „betroffen“ der NVD-Analyse. Welche CNA welcher Hersteller ist, steht in `catalog/cnas.yaml` (sonst entscheidet der Name; unbekannte CNAs gelten als Dritte). Bei Veeam, Ivanti, Node.js, Ubiquiti und Open-Source-Projekten kann so aus „möglicherweise“ ein „betroffen“ werden.
- **Sicherung herunterladen in jeder Größe**: Der Browser lädt eine verschlüsselte Sicherung jetzt selbst herunter – direkt auf die Festplatte, mit seiner eigenen Fortschrittsanzeige, auch bei mehreren GB; die Datei liegt nie mehr ganz im Arbeitsspeicher der Seite. Rückfrage, erneute Bestätigung, CSRF-Schutz, höchstens 6 je Stunde und einer zur Zeit bleiben; der Protokolleintrag entsteht, wenn der Download beginnt.
- **Anmeldung eines wartenden Kontos**: nach richtigem Passwort bzw. erfolgreicher Microsoft-Anmeldung die klare Meldung „Konto wartet auf Freigabe durch einen Admin“.
- **Teams**: Willkommens-Mails an wartende Konten gehen erst nach der Freigabe raus.

### Fixes
- **Vendor News: Versionen nach Build-Nummer und Grenzen in anderem Maßstab**: Zoho-ManageEngine-Produkte (ServiceDesk Plus, ADSelfService Plus, Password Manager Pro, PAM360, OpManager) werden nach ihrer Build-Nummer verglichen – „14.6 Build 14600“ ist nicht mehr „betroffen, Fix: 10509“ (CVE-2019-15046, CVE-2018-5799), Fix und Zielversion stehen als Build da („Update auf 14.9 Build 14920“), die eigenen Angaben von Zoho zählen mit, eine Version ohne Build gilt für jeden Build ihrer Linie. Aus der Durchsicht des ganzen Katalogs: Ein KB-Artikel, ein Commit, ein Datum oder ein Build in anderem Format (VMware Cloud Foundation „KB88287“, 3CX „2022-03-17“, Azure DevOps Server „20230601.3“, Acronis, Teams, Horizon „2203“, Office, Terraform, Lenovo XCC, Kaspersky) gilt nicht mehr als Version über allen Releases, sondern als „möglicherweise betroffen – nicht vergleichbar“; Trend Micro Apex One (on-prem) wird nicht mehr an den SaaS-Builds gemessen, IPFire liest die Core Updates der NVD, WAGO PFC vergleicht nach dem Firmware-Index (FW28).
- **Leere `secret.key` nach einem abgebrochenen ersten Start**: Der Schlüssel wird erst vollständig in eine Zwischendatei geschrieben und dann in einem Schritt unter seinen Namen gelegt – ein Abbruch oder eine volle Platte beim ersten Start hinterlässt keine leere Datei mehr, die jeder weitere Start ablehnt.
- **Linux mit docker compose**: `scripts/setup-env.sh` übergibt den Ordner `data/` an die App (UID 10001) – ein frisch geklonter Ordner gehörte dem, der geklont hat. Ist der Ordner nicht beschreibbar, nennt der Start den Befehl, der es behebt (`sudo chown -R 10001:10001 data`).
- **Sicherungs-Download unter Linux**: Die geprüfte Datei bleibt bis zum Senden geöffnet – Linux vergibt die Nummer einer gelöschten Datei sofort neu, eine unter gleichem Namen ausgetauschte Datei konnte die Prüfung passieren (schon als Nachtrag in 0.1.51).
- **Vendor News: der einmalige NVD-Abruf nach dem Update ist keine Änderung**: dass ein CVE-Eintrag jetzt seine CNA kennt, kann ein Urteil kippen („möglicherweise“ → „betroffen“) – das erzeugt keine Revision, kein „Geändert“-Ereignis und keine Benachrichtigung; die Ansicht zeigt das neue Urteil.
- **Vendor News: CNA-Erkennung**: `cert.at` gilt nicht mehr als Hersteller von cert-manager, Phoenix Technologies nicht mehr als Phoenix Contact; CERT@VDE und HackerOne bleiben Dritte (der Eintrag sagt nicht, für wen sie schreiben).
- **Versionen**: WAGO ohne Firmware-Index („04.06.03“) wird angenommen (dort, wo der Index entscheidet, „möglicherweise betroffen“); IPFire nimmt „2.27 Core Update 174“ und „2.27 - Core Update 174“; ManageEngine zeigt als Fix einen Build oder keinen, nie eine Linie wie „14.9“, und eine Linie ohne Build in den Angaben des Herstellers („14.6“) gilt für jeden ihrer Builds.
- **`secret.key`**: Fällt das Anlegen per Hardlink aus einem anderen Grund als „keine Hardlinks hier“ aus (volle Platte, E/A-Fehler), bricht der Start mit diesem Fehler ab, statt es auf dem alten Weg zu versuchen.
- **Meldungen in der Seitenleiste**: „wartet auf Freigabe“ und der Punkt an der Glocke gelten, solange wirklich etwas wartet – auch nach einer Freigabe durch einen anderen Admin oder wenn neuere Ereignisse die Zeile verdrängen; dazu „… hat den Aufstieg von … abgelehnt“.
- **Zwei erste Anmeldungen gleichzeitig**: Meldet sich ein neues AD-/Entra-Konto zweimal im selben Moment an, wartet es jetzt in beiden Fällen auf Freigabe – bisher konnte die zweite Anmeldung „Benutzername schon vergeben“ melden, weil sie das gerade angelegte eigene Konto für ein fremdes hielt.

### Sicherheit
- **Datenbank-Sperre für das Protokoll**: Mit dem Datenbank-Image gehört `audit_log` der eigenen Rolle `cobe_news_audit` (ohne Anmeldung). PostgreSQL selbst lässt die App Einträge nur hinzufügen, lesen und versiegeln – Ändern, Löschen, Leeren, `DROP` und `ALTER` lehnt die Datenbank ab. Das Aufräumen löscht über eine Funktion der Sperre und nie Einträge, die jünger als 90 Tage sind; der Anker `audit.pruned` bleibt. Eine Wiederherstellung legt die bisherigen Einträge beiseite (`cobe_news_audit.audit_log_replaced`), statt sie zu löschen – weiter in einer Transaktion, danach ist die Sperre aktiv. Sicherungen tragen die Sperre nie und lassen sich überall einspielen. Das Protokoll zeigt „Datenbank-Sperre: aktiv / nicht aktiv (Grund)“, die App schreibt es beim Start ins Log; `set_aside()` schreibt bei jedem Aufruf eine Warnung ins Log der Datenbank. Schützt gegen eine kompromittierte App, ein gestohlenes App-Passwort und SQL-Injection – nicht gegen den Superuser oder Zugriff auf Docker.
- **Freigabe an der Verzeichnis-ID** (objectGUID / Entra-Objekt-ID), nie am Namen – ein neu angelegtes Konto gleichen Namens wartet wieder; weder Abgleich, Team noch Anmeldung schalten ein wartendes oder abgelehntes Konto ein. Freigabe als Admin und Aufstieg zum Admin nur mit erneuter Bestätigung; Freigaben und Ablehnungen im Protokoll (`user.approval_pending`, `user.approved`, `user.declined`, `role.approval_pending`, `role.approved`, `role.declined`), wartende und Freigaben als auffällig markiert. Anmeldung und Freigaben sperren die Kontozeile – kein Wettlauf zwischen Anmeldung, Freigabe und Abgleich.
- **Einmaliger Download-Link für Sicherungen**: Nach den Prüfungen bekommt die Seite ein Ticket (256 Bit, nur als Hash gespeichert, 60 Sekunden gültig, einmal verwendbar, an Admin, Sitzung und Datei gebunden); eine andere Sitzung oder ein anderer Admin wird abgewiesen. Das Ticket steht in keinem Log (App-Zugriffsprotokoll, „Woher“ im Protokoll, nginx).
- **Datenbank-Image: die App kann ihre Datenbank nicht mehr löschen und keinen Code als Superuser ausführen**: `app-role.sql` nimmt `PUBLIC` das `CONNECT` auf `postgres` und `template1` – `DROP DATABASE` braucht eine Verbindung zu einer anderen Datenbank, die App hat keine mehr. Als Besitzerin der Datenbank konnte die App einen `search_path` für sie setzen, der eigene Funktionen vor `pg_catalog` stellt – db-init läuft bei jedem Start als Superuser und hätte sie als Superuser ausgeführt. db-init und seine SQL-Dateien arbeiten jetzt nur mit `pg_catalog`, Sitzungen des Superusers in der Datenbank bekommen einen eigenen `search_path`, den nur ein Superuser ändern kann.
- **Sammel-Freigabe**: „Auch alle wartenden freigeben“ gibt nie mehr frei, als der Dialog gezeigt hat – wartet inzwischen anderes, lehnt der Server ab und der Dialog fragt mit den neuen Zahlen noch einmal.

### Betrieb
- **Migrationen 0036 und 0037**: 0036 lässt jede NVD-Abfrage einmal vollständig abrufen, damit gespeicherte Hinweise ihre CNA bekommen (bis dahin gilt die bisherige Lesart); 0037 legt `users.pending_role` an.
- **Datenbank-Sperre**: Bestehende Installationen sind nach dem Update sofort gesperrt (db-init beim Start des neuen Datenbank-Images), neue wenige Sekunden nach dem ersten Start der App (der Datenbank-Container sieht alle 10 Sekunden nach, bis die Tabelle da ist). Ein Update von 0.1.4x direkt auf 0.1.52 ergänzt die Spalten der Integritätskette vor dem Sperren. Ohne das Image (eigenes PostgreSQL) ändert sich nichts. **Zurück auf 0.1.51** nur nach dem Aufheben der Sperre (docs/BETRIEB.md, *Datenbank-Sperre*).
- **Eigener Reverse Proxy**: Der Sicherungs-Download läuft jetzt über `/api/admin/backup/download/` (bisher `/api/admin/backup/files/`) – diesen Pfad ungepuffert durchreichen und nicht protokollieren (nginx: `proxy_buffering off`, `access_log off`). Das mitgelieferte nginx ist angepasst. Und: Mit `TLS_MODE=external` sendet die App seit 0.1.49 HSTS – vorher prüfen, dass der eigene Proxy die ganze Zertifikatskette ausliefert (docs/BETRIEB.md, HTTPS 3.).
- **Vorab-Laden**: Konten, die nie angemeldet waren und in keiner zugeordneten Gruppe und keinem Team mehr sind, werden gelöscht (nur wenn alle Gruppen lesbar waren; nie gesperrte/abgelehnte Konten oder solche mit laufender Anmeldung); das Protokoll behält sie. Entra braucht dafür `GroupMember.Read.All` und `User.Read.All` – wie Teams.
- **Vorab-Laden**: nicht lesbare Gruppen (etwa Entra ohne Graph-Berechtigungen) stehen nur noch im Protokoll, wenn es andere sind als beim letzten Lauf, sonst einmal am Tag – nicht mehr stündlich.
- **Portainer, Stack-Datei aus 0.1.48** (Dienst `assets`): beim Update einmal die neue `docker-compose.portainer.yml` einfügen und `COBE_NEWS_IMAGE` löschen – nur die Version umzustellen scheitert („COBE_NEWS_IMAGE must be Cobe News 0.1.48 or newer“).
- **Katalog** 2026.11.06-2: `cnas.yaml` (CNA → Hersteller; ohne Eintrag zählt nur der ganze Herstellername, nie ein allgemeines Wort; Zoho ManageEngine auch unter seiner NVD-Kennung), Versionsschemata `build` (ManageEngine) und `fw_index` (WAGO), IPFire liest „2.27 - Core Update 174“.

## 0.1.51 – Zeitfilter für News, Abgleich nach Quelle, Download verschlüsselter Sicherungen

### Neu
- **News: Filter „Zeitraum“** – Letzte Stunde, Heute, Gestern, 24 Stunden, 7 Tage, 30 Tage, „Seit meinem letzten Besuch“ oder ein eigener Zeitraum (Von/Bis mit Uhrzeit, Ortszeit); wahlweise nach Veröffentlichung oder Eingang. Aktiver Zeitraum als Chip mit Trefferzahl, im Link und in Ansichten (Schnellauswahl bleibt relativ: „Heute“ ist immer heute). Er gilt auch für die Schnellfilter-Zahlen, „Nur ungelesene“ und „Alle als gelesen“ (markiert nur, was der Filter zeigt).
- **Verschlüsselte Sicherungen herunterladen**: `.tar.enc` lassen sich in der App herunterladen – mit Rückfrage (die Datei braucht zum Einspielen die Passphrase) und erneuter Bestätigung der Identität; der Download steht als auffälliger Eintrag im Protokoll. Gestreamt, nur Sicherungen aus der Liste, höchstens 6 je Stunde und einer zur Zeit je Admin; das mitgelieferte nginx reicht ihn ungepuffert durch. Unverschlüsselte Sicherungen bleiben auf dem Server („Nur auf dem Server“, mit Grund).

### Verbessert
- **Vendor News ohne Hänger**: Nach einer Änderung für alle (Katalog, Einstellungen, EPSS) zeigen Übersicht, Seitenleisten-Zahl und Zähler die bisherigen Bewertungen, bis die neuen im Hintergrund berechnet sind – statt 4–9 Sekunden zu blockieren; KEV- und EUVD-Änderungen berechnen nur die betroffenen Produkte neu, EPSS- und Exploit-Listen nur die Produkte mit den geänderten CVEs.
- **CVE beobachten** liest die Hinweise über einen neuen Index (Migration 0034) – die Liste lädt in Millisekunden statt mehreren hundert; **/api/v1/vendor/findings** sortiert nur noch einmal je Datenstand.
- **News-Suche unter 3 Zeichen** liefert die Liste ohne Zahlen, mit Hinweis wie im Protokoll – schnell statt bis 550 ms.
- **Die Seite nennt den Grund**: Datenbank nicht erreichbar, Serverfehler, Server nicht erreichbar; ist der Browser offline, erscheint ein Hinweis statt endlosem „Wird geladen …“.
- **Eingegebene Namen können die Anzeige nicht mehr verdrehen**: Enthält ein Name oder eine Bezeichnung (Versionen, Regeln, Kanäle, Teams, Verzeichnisnamen, Zustellprotokoll) Schriftzeichen mit anderer Schreibrichtung oder unsichtbare Richtungszeichen, wird er abgeschirmt – der Text daneben bleibt in der richtigen Reihenfolge, und niemand kann so einen Wert vortäuschen. Die Oberfläche bleibt Deutsch und Englisch.
- **Vendor News**: Abgeschaltet zeigt die Seitenleiste weder Zahl noch roten Punkt; der Versionen-Reiter zeigt „Update verfügbar → …“ wie die Karte, wenn endoflife.date den neueren Fix noch nicht kennt; schlägt jeder Abruf fehl, steht „Abruf fehlgeschlagen“ statt „Erster Abruf läuft“.
- **„Cobe News öffnen“ führt zum Inhalt**: Bei einer Meldung öffnet der Knopf (Mail, Slack, Teams, Klick auf ntfy/Gotify/Desktop-Push) genau diese Meldung; bei mehreren die News-Liste gefiltert auf genau die Meldungen der Nachricht (`/?ids=…`, bis 50, sonst die ganze Liste) mit Chip „Aus der Benachrichtigung“. Vendor-News-Befunde eines Produkts öffnen das Produkt, eine weitergeleitete Meldung sich selbst.
- **Ortszeit auch in Chat-Karten und Weiterleitungen**: Teams, Slack, Discord, Telegram, Mattermost, ntfy, Gotify und „An mein Team weiterleiten“ zeigen die Zeit in Ortszeit mit Zone statt UTC – Kanäle in Europe/Berlin, die persönliche Teams-Karte in der Zeitzone der Person.
- **Persönliche Teams-Karte und Push in derselben Reihenfolge wie die Mail**: zuerst aktiv ausgenutzte und kritische Meldungen, dann nach Schwere.
- **Jeder Grund einer Bewertung nennt seine Quelle**: „laut Hersteller“ nur noch, wo das Urteil vom Hersteller kommt, sonst „laut NVD“, „laut CISA (ADP)“, „laut BSI“, „laut OSV“ oder „Quelle: …“.
- **Vendor News räumt alte Hinweise auf**: Hinweise (NVD, Palo Alto, Veeam, cvelistV5, OSV) zu Produkten, denen niemand mehr folgt oder die ausgeschaltet sind, werden ein Jahr nach ihrem letzten Speichern gelöscht – täglich in kleinen Portionen. Sie bleiben, solange eine ihrer CVEs beobachtet wird, eine gespeicherte Meldung sie nennt oder Meldungs-Details auf sie zeigen, oder solange sie im letzten Jahr eine Revision hatten. CSAF-Dokumente und Fortinet-Hinweise bleiben immer (sie ließen sich nicht vollständig neu abrufen).
- **Wieder folgen holt alles neu**: Folgt ihr einem Produkt wieder (oder schaltet es ein), beginnen seine Abfragen von vorn und holen gelöschte Hinweise vollständig zurück; die Auswertung wartet darauf, und wie bei einem neu gefolgten Produkt wird nichts Altes gemeldet.
- **Sicherungsliste** ordnet ihre Spalten nach der eigenen Breite – auch auf mittleren Bildschirmen ragt nichts heraus.

### Fixes
- **Keine stille veraltete Bewertung**: Schlägt die Neuberechnung eines Produkts fehl, zeigen Übersicht, Seitenleisten-Zahl und Zähler nicht dauerhaft den alten Stand – der Fehler wird angezeigt und protokolliert; ein Stand, der länger als fünf Minuten veraltet ist, wird nicht mehr gezeigt.
- **Zweiteilige Grenzen** („< 12.9“) gelten nicht als Fix der ganzen Hauptlinie – es entscheidet der Standardstatus des Eintrags; ein BSI-Dokument mit voller gespeicherter CVE-Liste gilt nie als vollständig bewertet.
- **Wieder gefolgtes Produkt** wird auch dann bewertet, wenn seine zurückgesetzte Stichwortsuche nach einer Katalogänderung nicht mehr läuft.
- **„Datenbank nicht erreichbar“** (503) nur noch bei Fehlern der Datenbank – ein abgewiesener Verbindungsversuch eines Webhook- oder Mail-Tests bleibt ein normaler Fehler.
- **Kein neues falsches „nicht betroffen“**: Ein „möglicherweise“ eines BSI-Dokuments wird nur noch zu „nicht betroffen“, wenn jede seiner CVEs einen CVE-Eintrag hat, der das Produkt bewertet; nur eine ausschließende Grenze („< 12.9.8“) gilt als Fix der Linie; „laut Hersteller nicht betroffen“ stuft das „betroffen“ der NVD nur herab, wenn der Hersteller selbst Bereiche angibt.
- **Aufräumen verliert nichts bei gemeinsamer CPE**: Ein Hinweis, den die Abfrage eines noch gefolgten Produkts liefert (Windows-Server-Rollen, Firefox/ESR, PAN-OS/Panorama …), bleibt; wieder folgen wartet auch auf die Stichwortsuche. BSI-Dokumente aus Meldungen, die kein Produkt betreffen, werden nach einem Jahr aufgeräumt.
- **Katalog-Pflege**: Das Stundenbudget zählt jede gesendete Anfrage genau einmal (bisher doppelt – das Budget war halbiert, daher „stopped: budget“ bei jedem Lauf); ist die NVD nicht erreichbar, endet der Schritt bei der ersten Störung.
- **Versionen**: unsichtbare Zeichen und Richtungszeichen werden entfernt, Vollbreiten-Ziffern gelten als normale; dieselbe Version mit derselben Bezeichnung wird mit Hinweis abgelehnt.
- **News-Quellen**: derselbe Feed in anderer Schreibweise (Host groß, IDNA, Standard-Port) wird als vorhanden erkannt.
- **HEAD-Anfragen** funktionieren überall, wo GET öffentlich ist; ohne Datenbank antwortet `/api/health` mit 503 statt 500.
- **News**: Ein Link `?story=` mit ungültiger Kennung zeigt „Meldung nicht mehr vorhanden“; ein unbekannter Bewertungsgrund erscheint als Satz statt als Textschlüssel („Microsoft Patchday“ wird lesbar angezeigt).
- **Sicherung**: „Ein Download zur Zeit“ gilt auch bei gleichzeitigen Anfragen.
- **Vendor News**: Ein unbekanntes Produkt zeigt im Kopf nicht mehr dauerhaft „Wird geladen …“.
- **BSI-Warnungen gelten nicht mehr als Herstellerhinweis**: „alle Versionen“ ohne Versionsangabe wird gegen CVE-Einträge, die „nicht betroffen“ sagen, zu „möglicherweise betroffen“; ein „nicht betroffen“ des BSI zählt nie mehr gegen ein „betroffen“ der CVE-Einträge (z. B. Python 3.15.2, CVE-2026-103995).
- **Hersteller gegen NVD-Analyse**: Sagt der Hersteller ausdrücklich „nicht betroffen“ (außerhalb seiner Bereiche oder Fix der Linie), die NVD-Analyse aber „betroffen“, steht „möglicherweise betroffen“ mit beiden Quellen.
- **Fix-Releases**: Ein Release über dem Ende eines betroffenen Bereichs derselben Linie gilt als behoben (GitLab 12.9.8, PAN-OS 12.2.4-h1, PHP 8.5.12).
- **Linux-Kernel**: Commit-Bereiche werden nicht mehr als Versionen gelesen – vorher „betroffen, Fix in <Commit>“ für Kernel, die das Problem nicht haben.

### Betrieb
- **Migration 0034**: Index auf `vendor_advisories.ident`.
- **Speicher**: Empfehlung `APP_MEM=768m` ab etwa 30 Produkten oder 20 000 Hinweisen, `1g` ab 100 Produkten (Standard bleibt 512m); Handbuch: sehr große Sicherungen (ab etwa 1 GB) besser per `docker cp` kopieren.
- **Release-Pipeline**: Die drei Images werden zuerst nur unter ihrem Digest abgelegt und signiert; erst wenn alle drei gebaut und signiert sind (und Signaturen und Attestierungen geprüft), bekommen genau diese Digests den Versions-Tag – ohne Neubau. `latest` zeigt nur auf das höchste Release; ein abgebrochener Lauf hinterlässt keinen halben Stand.
- **Erster Lauf nach dem Update**: Auf einer Installation, die schon lange Produkte entfolgt hat, löscht der erste tägliche Lauf viele Hinweise auf einmal (gemessen: rund 150 000 in 22 s, ohne spürbare Wartezeit).
- **Eigener Reverse Proxy**: den Pfad `/api/admin/backup/files/` ungepuffert durchreichen (Handbuch).

## 0.1.50 – Protokoll mit Zusammenhang und Integritätskette, Aufbewahrung robust, Sicherungen verständlich

### Neu
- **Protokoll, aufgeklappter Eintrag**: „Wer“ (Rolle damals, Notfall-Konto, Anmeldeart, Sitzung), „Woher“ (Adresse mit Einordnung, Weg über Proxy, Browser/System grob, Anfrage und Anfrage-ID), „Was genau“ (Ort in der App, Feldnamen, Vorher/Nachher farbig, Verlauf des Ziels) und „Zusammenhang“ (gleiche Sitzung, gleiche Adresse in 24 Std., vorige Anmeldung, Hinweise).
- **Protokoll, Filtern direkt am Wert**: kleine Symbole neben jedem Wert (filtern, öffnen, kopieren), Filter-Chips mit Trefferzahl, Schalter „Nur Auffälliges“, Zeitraum mit 24 Std./7/30/90 Tagen; Eintrag als JSON kopieren.
- **Protokoll, Integritätskette**: Jeder Eintrag ist mit dem vorigen verkettet und mit dem Hauptschlüssel signiert, etwa minütlich versiegelt; Prüfung beim Öffnen und stündlich, `python -m app.cli verify-audit`, ein Fund wird selbst protokolliert und bleibt sichtbar, bis er bestätigt wird. Der Zustand der Kette ist selbst signiert; ein veränderter Zustand oder ein anderer Schlüssel wird angezeigt und nie von selbst neu verankert – das tut nur ein Admin auf dem Server (`verify-audit --accept-new-key` oder eine Wiederherstellung mit `--ignore-key`), protokolliert als „Protokoll-Kette neu verankert“. Jedes Aufräumen hält den neuen Anfang als Eintrag in der Kette fest. Stündlich steht das Ende der Kette als Zeile im Log (`audit chain head: …`) – zum Weiterleiten an ein externes Log-System. Was die Kette beweist und was nicht, steht im Handbuch (Betrieb → Protokoll).
- **Protokoll, Auffälligkeiten**: Notfall-Konto nachts/am Wochenende, neue Adresse eines Admins, Fehlversuche vor der Anmeldung, Rolle auf Admin, kürzere Aufbewahrung, Export, nachträglich geschriebene oder in der Zukunft datierte Einträge werden markiert.
- **Anfrage-ID**: Jede API-Antwort trägt eine (`X-Request-ID`, im Zugriffs-Log als `rid=…`, im Protokolleintrag).
- **`BACKUP_PASSPHRASE_FILE`** (mit `BACKUP_SECRET_DIR`): Die App liest die Passphrase aus einer Datei – so ist auch „Jetzt sichern“ verschlüsselt, ohne Passphrase in der .env oder in Portainer. `BACKUP_PASSPHRASE` geht vor; eine fehlende oder unlesbare Datei verhindert die Sicherung und steht auf der Seite.
- **Handbuch „Schritt für Schritt: sichern, herunterladen, einspielen“** für die lokale Installation und Portainer, mit allem, was man dafür braucht (Passphrase bzw. Kopie von secret.key, Datenbank-Passwort, Version).

### Verbessert
- **Protokoll-Suche mit eigenem Index**: ab 3 Zeichen in Millisekunden, auch bei Hunderttausenden Einträgen (Migration 0033).
- **Zahlen mit Tausendertrennzeichen** (Export-Hinweis, Aufbewahrung der Nachrichten, Zeilen einer Sicherung); auf schmalen Bildschirmen zeigt der Kettenstatus bei einem Problem einen kurzen Text.
- **Protokoll**: alle Angaben in den Einzelheiten mit Namen und lesbaren Werten (Größen in MB, Dauern, Gründe, Auslöser, Schritte) statt technischer Schlüssel; der Rücksicherungs-Test von der Kommandozeile erscheint als „ausgeführt“ mit Ergebnis.
- **Sicherung**: Die Liste zeigt „Verschlüsselt · Schlüssel enthalten“ bzw. „Unverschlüsselt · Schlüssel getrennt aufbewahren“ – mit Erklärung per Hover, Fokus und Antippen; die Anzeige ragt nicht mehr aus der Tabelle.
- **Passphrase-Datei** wird nur als normale Datei gelesen (ein Symlink darauf zählt, z. B. ein Docker-Secret), ohne zu blockieren – eine Pipe, ein Gerät oder ein hängender Mount lässt die App nicht stehen, die Seite meldet „nicht lesbar“.
- **Handbuch**: Der cron-Befehl gibt die Passphrase über die Standardeingabe (`--passphrase-file -`), nicht per `-e BACKUP_PASSPHRASE="$(cat …)"` – so steht sie in keiner Prozessliste; das Einspielen eines aufbewahrten Schlüssels (Portainer) prüft die Datei und behält den bisherigen unter einem Namen mit Zeitstempel.
- **Sicherung**: Neben „Jetzt sichern“ steht, ob die Sicherung verschlüsselt wird; liegen verschlüsselte Sicherungen vom cron-Job daneben, wird der Unterschied erklärt. Ein neuer Hinweis sagt, dass Sicherungen nur auf dem Server liegen und Herunterladen und Einspielen dort per Befehl geschehen; der Rücksicherungs-Test ist nur eine Probe in einer Wegwerf-Datenbank.
- **Export** deutlich als „keine Sicherung, nicht wieder einlesbar“ gekennzeichnet (JSON für Tools, CSV für Excel).
- **Protokoll-Export**: Trennzeichen nach Sprache (Deutsch: Semikolon), Hinweis und letzte Zeile, wenn bei 100 000 Einträgen gekürzt wird, mehr Spalten (Sitzung, Browser, Anfrage, Kette).
- **Protokoll**: Akteur-Liste schnell und sortiert, neue Indizes für Adresse, Sitzung, Auffälliges und Akteurart; Aufräumen einmal am Tag in Paketen; „Prüfung läuft …“ statt Warten während der stündlichen Prüfung.
- **Protokoll**: Die Kommandozeile protokolliert jetzt auch `export`, `new-setup-token`, `migrate-sqlite` und `restore-test`; ein von Hand gestarteter Team-Abgleich nennt den Admin; Entscheidungen bei einer Verzeichnis-Anmeldung tragen deren Adresse.
- **Kürzere Aufbewahrung der News fragt nach**: Vorher steht da, wie viele Meldungen beim nächsten Aufräumen endgültig gelöscht werden; bestätigt wird mit „Löschen und speichern“.
- **Übersicht der Aufbewahrung**: Betriebs-Referenz und Handbuch (Betrieb) listen alle Daten mit Frist, Vorgabe und wo sie einzustellen ist – auch die bisher nicht beschriebenen (persönliche Zustellungen und Wochenrückblick 90 Tage, CVE-beobachten-Ereignisse 90 Tage, EPSS-Werte und Einzelabfragen 30 Tage, Gelesen-Markierungen 30 Tage, Vendor-News-Ereignisse solange gefolgt).

### Fixes
- **Protokoll-Kette**: Fehlen die neuesten Einträge, merken das auch die Prüfung beim Öffnen und die stündliche Prüfung – nicht erst die Kommandozeile. `verify-audit --accept-new-key` bestätigt einen gerade gefundenen Fehler im selben Lauf; „Prüfung läuft …“ aktualisiert sich selbst.
- **Aufräumen läuft Schritt für Schritt**: Scheitert ein Aufräumschritt (etwa an einer Sperre in der Datenbank), laufen die übrigen trotzdem – bisher blieben dann bis zur nächsten Stunde auch Protokoll, Zustellprotokoll, Gelesen-Markierungen und Anmeldesperren liegen, bei einem dauerhaften Fehler für immer. Die Vendor-News-Schritte (Einzelabfragen, Revisionen, EPSS) laufen jeder für sich und nach einem Fehler eine Stunde später erneut statt erst am nächsten Tag.
- **Kein Deadlock mehr beim Löschen alter Meldungen**: Die Aufbewahrung löscht in kurzen Portionen und überspringt Zeilen, die gerade ein anderer Vorgang ändert – sie kommen beim nächsten Lauf dran.
- **Meldungen ohne eigenes Datum kommen nicht mehr als neu zurück**: Antwortete ein Feed länger als die Aufbewahrung mit „unverändert“ (304), fiel er aus oder waren News ausgeschaltet, löschte die Aufbewahrung seine noch gelisteten Meldungen ohne Datum – beim nächsten Abruf kamen sie als neu, ungelesen und mit Benachrichtigung wieder. Jetzt geht eine solche Meldung erst, wenn ihr Feed (und jeder weitere Feed mit derselben Adresse) seit ihrer letzten Sichtung gelesen wurde und sie nicht mehr listet.
- **News wieder einschalten schickt keinen Rückstand**: Der erste Abruf nach dem Wiedereinschalten des Hauptschalters gilt wie bei einer wieder eingeschalteten Quelle als Ausgangsstand.
- **Änderungen eines wieder aufgetauchten Hinweises werden gemeldet**: Kam ein entfernter Hinweis später wieder, begann seine Revisionszählung von vorn – die nächste Änderung bekam eine schon vergebene Nummer, ihre Benachrichtigung ging nie hinaus. Die Zählung geht jetzt weiter.
- **Aufräumen auch bei ausgeschalteter Vendor News**: Alte Einzelabfragen, Revisionen und EPSS-Werte werden auch dann entfernt.
- **Protokoll-Export** schlug während des Versiegelns durch einen anderen Prozess nicht mehr fehl; ein Eintrag mit Zeit in der Zukunft hält das Aufräumen nicht mehr auf.
- **Protokoll**: Ein ungültiger Seiten-Cursor oder ein extremes Datum ergibt 422 statt 500; eine Adressänderung auf demselben Host erscheint als „geändert“ statt als zwei gleiche Werte; lange Produkt-Kennungen werden nicht mehr als „geheim“ geschwärzt.

### Sicherheit
- **Protokoll**: Eine Sitzung, die nach fünf falschen Codes (zweiter Faktor, erneute Bestätigung, Passwortwechsel) endet, wird protokolliert; Kontosperren nennen den Schritt.
- **Protokoll**: Sperren unbekannter Anmeldenamen nennen den Namen nie mehr (er könnte ein Passwort sein) und sind pro Stunde begrenzt – kein Fluten des Protokolls über geteilte Adressen.
- **Protokoll- und Daten-Export** nur noch mit dem CSRF-Token der Seite – nicht per direkt eingegebener Adresse oder Link von außen.
- **CSV-Formelschutz** auch nach Komma/Semikolon innerhalb einer Zelle.
- **Schwärzung erweitert**: Zugangsdaten in Adressen jedes Schemas, Adressen in Freitext, JWT und bekannte Token-Formen, `Authorization`, Steuer- und Richtungszeichen (auch in der Oberfläche isoliert).

### Betrieb
- **Migration 0031** (neue Spalte `news_sources.parsed_at`): Meldungen ohne eigenes Datum bleiben nach dem Update, bis ihr Feed einmal neu gelesen wurde.
- **Migration 0032**: neue Spalten und Indizes im Protokoll. Nach dem Update werden die vorhandenen Einträge versiegelt (rund 16 000 je Sekunde); danach ist die Tabelle etwa doppelt so groß – `VACUUM` macht den Platz nur wieder nutzbar, verkleinern lässt sie `VACUUM FULL audit_log` (kurze exklusive Sperre, etwa 4 s je 450 000 Einträge; Handbuch Betrieb → Protokoll).
- **Migration 0033**: Suchindex für das Protokoll.
- Browser (grob), Sitzungskennung und Adresse im Protokoll unterliegen der Protokoll-Aufbewahrung (Handbuch: Betrieb → Protokoll).
- **Compose-Dateien**: neues optionales Volume `backup-secret` (leer, solange `BACKUP_SECRET_DIR` nicht gesetzt ist).

## 0.1.49 – Stack ohne Einmal-Container, ein Schalter hinter eigenem Reverse Proxy, neue Alert-Mail

### Verbessert
- **Nur noch Dienste, die laufen**: Datenbank und Proxy haben eigene kleine Images (`cobe-news-db`, `cobe-news-proxy`, signiert wie die App). Die Datenbank legt die Rolle der App bei jedem Start selbst an und meldet sich erst danach „healthy“ – die Einmal-Container `db-init` (lokal und Portainer) und `assets` (Portainer) gibt es nicht mehr, Portainer zeigt keine beendeten Container mehr.
- **Hinter eigenem Reverse Proxy reicht `PROXY_ENABLED=0`**: TLS gilt dann als extern, und die App übernimmt die Client-Adresse von ihrem Docker-Gateway (über das unter Linux nur der Host selbst kommt – der App-Port ist an 127.0.0.1 gebunden). Auf Docker Desktop, wo auch andere Container über das Gateway kommen, vertraut sie niemandem von selbst. `TRUSTED_PROXIES` wirkt weiter als Vorgabe, `none` vertraut niemandem.
- **Portainer-Datei**: am Anfang zwei fertige Blöcke zum Abschreiben – mit und ohne eigenen Reverse Proxy.
- **Benachrichtigungs-Mail überarbeitet**: Je Meldung eine Zeile mit Produkt (wenn sicher bekannt), den ersten drei CVEs und den Themen („Aktiv ausgenutzt“, „Zero-Day“, „Exploit veröffentlicht“ …); Meldungen, die ein gefolgtes Produkt betreffen, tragen „Betrifft eure Produkte: …“ – bei einer auf Teams beschränkten Regel nur die Produkte dieser Teams. Reihenfolge: zuerst aktiv ausgenutzte und kritische Meldungen, dann, was eure Produkte betrifft, dann nach Schwere, die neueste zuerst. Nach derselben Reihenfolge wählt eine Sammelnachricht (auch in den Chat-Kanälen) ihre zehn aus – ein niedriger Befund eines eigenen Produkts verdrängt nie eine ausgenutzte oder kritische Meldung.
- **Betreff und Kopf der Mail**: Der Betreff nennt, worum es geht („[Cobe News] 5 neue Meldungen: Emerson Ovation, SolarWinds Dameware +3“); statt der doppelten Überschrift steht darunter eine Zeile „Höchste Schwere: Hoch · 1 betrifft eure Produkte · 1 aktiv ausgenutzt“.
- **BSI-Kennzeichen aus dem Titel**: „[NEU]“, „[UPDATE]“, „[UNGEPATCHT]“ und „[kritisch]“ … „[niedrig]“ vorne im Titel fallen in Mail, Chat-Karten und Push weg – Schwere und Thema stehen ohnehin dabei; der Webhook bekommt den Titel unverändert.
- **Ortszeit statt UTC in der Mail**: „04.11.2026 11:19 MEZ“ – Kanäle in Europe/Berlin, persönliche Nachrichten in der Zeitzone der Person.
- **Dunkelmodus**: Die Mail hat ein eigenes dunkles Farbschema (Apple Mail, iOS, Outlook für Mac und Outlook.com, Thunderbird); die Schwere-Plaketten sind in beiden Modi gut lesbar.
- **Kompakte Liste ab 6 Meldungen**: eine Zeile je Meldung (Schwere, Produkt, Titel als Link in Cobe News) statt langer Karten.
- **Warum die Mail kommt**: Der Fuß nennt die Regel mit „Regel bearbeiten“ – der Link öffnet die Regel direkt im Editor (Einstellungen › Kanäle & Regeln).
- **News ausgeschaltet**: Die Seite zeigt nur noch den Hinweis „News sind ausgeschaltet“ – ohne Filter darunter, die nichts bewirken könnten.

### Fixes
- **Gateway in der Anleitung**: Das Docker-Netz `edge` hat das Gateway `172.31.250.128` (erste Adresse von `EDGE_RANGE`), nicht `.1` – die Empfehlung `TRUSTED_PROXIES=172.31.250.1/32` war falsch und ließ die App alle Besucher unter einer Adresse sehen.

### Entfernt
- **Quellen „CISA Alerts“ und „Rockwell Automation“**: Beide lehnen automatische Abrufe aus den meisten Netzen ab (HTTP 403) und lieferten nie. Sie verschwinden beim Update aus jeder Installation (im Protokoll als Löschung durch das System); Regeln und Desktop-Auswahl lassen sie los, Meldungen, die nur eine dieser Quellen brachte (CISA Alerts vor 0.1.7), gehen mit. CISAs KEV-Katalog bleibt; OT-Meldungen kommen weiter über CERT@VDE, Siemens ProductCERT und SecurityWeek ICS/OT. Wer eine der Quellen erreicht, kann ihre Adresse als eigene Quelle eintragen.

### Betrieb
- **Update lokal**: `docker compose up -d --build --remove-orphans` – entfernt den alten Container `cobe-news-db-init`; Daten, Volumes und Netz bleiben. Mit `docker-compose.image.yml` statt `COBE_NEWS_IMAGE` jetzt `COBE_NEWS_VERSION` (oder alle drei Image-Variablen).
- **Update Portainer**: neue Datei einfügen, `COBE_NEWS_IMAGE` aus den Variablen löschen, *Update the stack*; die alten Container `assets`/`db-init` und die Volumes `<stack>_deploy-postgres`/`<stack>_deploy-nginx` können weg.
- **Eigener Reverse Proxy, alter Rat**: Wer bis 0.1.48 `TRUSTED_PROXIES=172.31.250.1/32` gesetzt hat, entfernt diese Zeile (oder setzt sie leer) – das Gateway des Netzes `edge` ist `172.31.250.128`, und ein gesetztes `TRUSTED_PROXIES` ersetzt es; sonst steht weiter jede Anfrage unter `.128`. Die App warnt beim Start.
- **Gateway nur, wenn sicher**: `PROXY_ENABLED=0` vertraut dem Gateway nur, wenn es in `EDGE_SUBNET` liegt und die App sicher auf einer Linux Docker Engine läuft; auf Docker Desktop, OrbStack, Colima, WSL2 – oder wenn DNS keine klare Antwort gibt – glaubt sie niemandem (Log `proxy: … trusted from nobody`; `TRUSTED_PROXIES=<Gateway>/32` erzwingt es).
- **Eigener Reverse Proxy, Sonderfälle**: Steht einer der Host-Namen (`host.docker.internal`, `host.containers.internal` …) in `/etc/hosts` des Containers – Podman Machine, oder `extra_hosts: …:host-gateway` –, vertraut die App dem Gateway nicht von selbst; ebenso ohne erreichbares DNS. Dann `TRUSTED_PROXIES=<Gateway>/32` setzen (das Gateway steht in der Startzeile der App bzw. in `docker network inspect <Projekt>_edge`).
- **HSTS** mit `external` nur bei ausdrücklich gesetztem `TLS_MODE=external` (oder `HSTS=1`) – nicht, wenn es sich bloß aus `PROXY_ENABLED=0` ergibt; wer es bisher gesetzt hatte, behält es.
- **Portainer, einmalig beim Wechsel auf 0.1.49**: Die neue Stack-Datei einfügen – mit der Datei aus 0.1.48 und nur einem höheren `COBE_NEWS_IMAGE` startet der Stack nicht (Meldung „/srv/deploy/postgres missing …“). Ab 0.1.49 reicht für ein Update `COBE_NEWS_VERSION` auf die neue Version und *Update the stack* mit *Re-pull image*, solange das CHANGELOG nichts anderes sagt.
- **Datenbank-Container**: PID 1 läuft nach dem Vorbereiten des Datenordners als `postgres` ohne Capabilities; `docker kill -s HUP` lädt die Konfiguration neu.
- **Neue Pakete auf ghcr.io**: `cobe-news-db` und `cobe-news-proxy` – nach dem ersten Release einmal auf „Public“ stellen.
- **Tests ohne Ablaufdatum**: Testdaten mit festem Datum laufen jetzt relativ zum Testtag – mehrere Tests wären ab Ende November ausgefallen und hätten die Release-Pipeline gestoppt.

## 0.1.48 – Portainer-Stack

### Neu
- **Portainer-Stack**: `docker-compose.portainer.yml` lässt sich in Portainers Stack-Editor einfügen – Werte als Umgebungsvariablen setzen, deployen; kein Checkout, keine Dateien auf dem Host. Die Dateien für Datenbank-Init und Proxy kommen dafür mit dem Image und werden bei jedem Start in den Stack kopiert. Anleitung in docs/BETRIEB.md („Portainer (Stack-Editor)“).

### Verbessert
- **TLP:GREEN auf der Übersichtskarte**: Die Plakette steht neben der Zeile statt darin – ein Antippen erklärt sie auch am Handy, statt den Befund zu öffnen.

### Betrieb
- Das Image enthält jetzt `deploy/postgres` und `deploy/nginx` unter `/srv/deploy` (für den Portainer-Stack); die lokale Installation mit `docker-compose.yml` bleibt unverändert.
- `db-init` hinterlässt kein anonymes Volume mehr (das Postgres-Image erklärt eines; jetzt tmpfs). Ein bestehendes, leeres hängt Compose beim Update weiter an – einmal `docker compose up -d --force-recreate --renew-anon-volumes --no-deps db-init` löst es, danach `docker volume prune` (nur `db-init`, nie `db`: die Datenbank liegt im benannten Volume `db18`).

## 0.1.47 – Exploit-Hinweise, Themen in Regeln, Update-Hinweis und Härtung

### Neu
- **Exploit-Hinweise**: Plakette „Exploit-Code öffentlich“ mit Links an Befunden, Meldungen und beobachteten CVEs – aus den Listen von Metasploit und nuclei-templates (an) und Exploit-DB (aus, zuschaltbar); einmal täglich, nur CVE und Link, nie Exploit-Code.
- **Neues Thema „Exploit veröffentlicht“** in News, aus CISA-Einstufung und den Exploit-Listen; beobachtete CVEs melden sich, wenn ein Exploit erscheint.
- **Themen in Benachrichtigungsregeln** sowie für Desktop- und Push-Benachrichtigungen.
- **„Betrifft unsere Produkte“** als Schnellfilter in News mit Anzahl und Plakette „Unser Produkt: …“ auf den Karten.
- **Update-Hinweis für Admins**, wenn auf GitHub eine neuere Version erschienen ist (abschaltbar). Nur ein Hinweis – aktualisiert wird nichts von selbst. Läuft eine Version, die noch nicht veröffentlicht ist, steht das unter *Über Cobe News* so da.
- **TLP:GREEN je CSAF-Quelle zulassen** (aus ab Werk); solche Inhalte sind überall als „TLP:GREEN – nur intern weitergeben“ gekennzeichnet.
- **Katalog 2026.11.03-2 – 14 neue Produkte**: BookStack, BloodHound (Community Edition), Velociraptor, DFIR-IRIS, NetBox, Oxidized (Weboberfläche oxidized-web), Semaphore UI, Dockge, Wiki.js, Apache Guacamole sowie PingCastle, Purple Knight, GPOZaurr und ScubaGear (ohne CVE-Daten, nur News). Greenbone/OpenVAS deckt jetzt auch die Teile der Community Edition ab (gvmd, openvas-scanner).
- **Fertiges Image nutzen**: optional `docker-compose.image.yml` mit dem signierten Image von ghcr.io statt lokalem Bauen.

### Verbessert
- **Dringlichkeit**: ein öffentlicher Exploit zählt +10, nicht zusätzlich zu „aktiv ausgenutzt“.
- **Versionsprüfung**: Firefox ESR und Jenkins LTS nehmen nur Versionen ihrer eigenen Linien an; Exchange-Versionen mit führenden Nullen werden vereinheitlicht; „Mozilla Firefox“ einheitlich benannt.
- **Katalog-Änderungen verknüpfen gespeicherte Advisories neu** – angezeigt, aber nicht gemeldet.
- **Dovecot** über die Open-Xchange-Angaben, **iDRAC10** mit CPE, Dells „… or later“-Angaben werden verstanden.
- **Anmeldeseite und mobile Seitenleiste** ohne kurzes Flackern beim ersten Laden.

### Fixes
- **CPEs mit Doppelpunkt im Namen** (z. B. mailcow) werden beim Abgleich richtig erkannt.
- **Meldungsdetails** nutzen nur noch frei weitergebbare Dokumente.
- **Falsches „betroffen“ durch CISAs Ergänzung**: NVD liefert neben den Angaben des Herstellers auch CISAs Ergänzung (ADP) mit. Beide standen bisher ununterscheidbar nebeneinander, und CISAs Vorgabe „alle anderen Versionen betroffen“ galt als Aussage des Herstellers (GitLab 19.5.3 bei CVE-2024-4835). Jetzt entscheidet der Hersteller; CISAs Angaben zählen nur, wo er das Produkt nicht nennt. Die gespeicherten NVD-Einträge werden beim nächsten fälligen Abruf je Produkt vollständig neu geholt.
- **Bereiche im Versionsfeld**: Viele Hersteller (und GitHubs Hinweise) schreiben den Bereich ins Versionsfeld („>= 3.2.0, < 4.7.1“, „< 25.7.0“). Das wurde als eine einzige Version gelesen: Die Version mit dem Fix galt als „vom Hersteller als betroffen gelistet“, Versionen mitten im Bereich als „neuer als gelistet“. Betraf u. a. GitLab, TYPO3, Wazuh, LibreNMS, Squid, Redis.
- **CISAs Ergänzung (ADP) nie über der NVD-Analyse**: Sie zählt nur noch, wo weder die NVD-Analyse noch der Hersteller das Produkt nennt, und ihre Vorgabe „alle anderen Versionen betroffen“ gilt nie (VMware Cloud Foundation CVE-2022-22948 zeigte sonst „betroffen“ für 4.5.2). Schon gespeicherte NVD-Einträge werden sofort richtig gelesen, nicht erst nach dem nächsten Abruf.
- **„Möglicherweise betroffen“ trotz NVD-Analyse**: Schreibt der Hersteller die betroffenen Versionen nur als Text („versions prior to v22.09“), entscheidet jetzt die Analyse der NVD statt eines offenen „möglicherweise“ (BookStack CVE-2022-40690).
- **„Langsam“ in der Quellen-Gesundheit** kam auch von einem einzelnen großen Download, etwa dem ersten vollständigen NVD-Abruf eines neu verfolgten Produkts (GitLab: 6 MB in 4 Seiten). Downloads über 1 MB je Anfrage zählen dafür nicht mehr; die angezeigte mittlere Antwortzeit enthält sie weiter.

### Sicherheit
- **Startpasswörter laufen nach 7 Tagen ab** (einstellbar 1–30).
- **Größenlimit für Anfragen auch in der App** (1 MiB, `MAX_BODY_BYTES`).
- **Warnung bei kurzem `SECRET_KEY`** im Log und unter Einstellungen → HTTPS.
- **Verdächtiges im Log**: CSRF-Fehler gedrosselt protokolliert; zu viele Fehlversuche am Notfall-Konto erzeugen Warnung, Protokolleintrag und Hinweis für Admins.
- **Unsichtbare Richtungs- und Steuerzeichen** werden aus allen Benachrichtigungen entfernt.

### Betrieb
- **Bekannte Hostnamen**: Der Proxy antwortet nur noch auf die Namen aus `BASE_URL`, `NEWS_HOSTNAME`, `TLS_NAMES` sowie localhost; andere bekommen „Unbekannter Hostname“ (421). Wer Cobe News über eine weitere IP oder einen weiteren Namen aufruft, trägt sie in `TLS_NAMES` ein. Unverschlüsseltes http auf dem https-Port wird umgeleitet.
- **Neue Variable `NEWS_BIND`** in der Compose-Datei (aus `BIND`) für die Warnung beim Start des Proxys.
- **Neue ausgehende Verbindungen**: raw.githubusercontent.com (Exploit-Listen), gitlab.com (Exploit-DB, nur wenn an), api.github.com (Update-Hinweis).
- **Migrationen 0026 bis 0029**.

## 0.1.46 – Themen-Filter, neues Nachrichtenformat und CVEs nach Produkt

### Neu
- **Themen-Filter in News**: Aktiv ausgenutzt, Zero-Day, Ransomware, Ohne Patch, Vorfall/Datenleck, Lieferkette, Phishing und OT/ICS – mit Anzahl je Thema, Schnellfiltern, Plaketten auf den Karten und der Begründung in der Schublade.
- **Quellen nach Art gruppiert**: im Quellenfilter etwa „Alle: Behörden & CERTs“.
- **Nachrichten als Karte in allen Chat-Kanälen**: Discord, Teams, Slack, Mattermost und Telegram zeigen Produkt, Quelle, Kategorie und eine Kurzbeschreibung statt eines langen Textes; ntfy und Gotify dasselbe als Text; bei vielen Meldungen eine kompakte Liste.
- **Beobachtete CVEs nach Produkt gruppiert**: „Gruppieren nach“ Produkt (neu, Standard), Herkunft oder Keine – CVEs zu GitLab landen in der Gruppe GitLab, egal wie sie hinzugefügt wurden.

### Verbessert
- **„An mein Team weiterleiten“** im selben Kartenformat, der Kommentar als eigenes Feld.
- **Aktuelle Produktnamen in Benachrichtigungen**, auch für umbenannte und zusammengelegte Produkte.
- **KEV nur noch einmal geladen** und täglich auch ohne gefolgte Produkte; bei einer Sperre durch www.cisa.gov kommt er vom offiziellen Spiegel auf GitHub.

### Fixes
- **Pressemeldungen über eine Meldepflicht** („aktiv ausgenutzte Schwachstellen müssen gemeldet werden“) gelten nicht mehr als kritischer Angriff.

### Betrieb
- **Migration 0024**: Themen je Meldung; ältere Meldungen werden im Hintergrund nachberechnet.

## 0.1.45 – Katalog-Erweiterung

### Neu
- **Rund 95 neue Produkte**, darunter die Windows-Server-Rollen (WSUS, Domain Controller, RDS, NPS, RRAS, DHCP), Trellix ePO, BeyondTrust, PaperCut, 3CX, FRITZ!Box, DrayTek, NCP, baramundi, RMM-Werkzeuge, Mail-Systeme, TK-Anlagen, OT-Fernzugänge, Speicher und Druckerfirmware – der Katalog hat jetzt über 900 Produkte.
- **Open-Xchange als CSAF-Quelle.**
- **Viele Alternativnamen** in der Suche, etwa VBR, SCCM/MECM, Lync, M365 Apps, Check_MK, NSX-T oder XenApp.

### Verbessert
- **Doppelte Produkte zusammengelegt** (DB2, Horizon, SRX, Harbor, Stormshield); gefolgte Produkte, Versionen, Teams, Ansichten und Stummschaltungen ziehen mit um, ohne erneute Benachrichtigung.
- **Cisco SMA heißt richtig Cisco ESA**, Zyxel-Firewalls haben echte CPEs, viele Kategorien korrigiert.

### Betrieb
- **Migration 0025**: zusammengelegte Produkte.
- **Citrix**: Es gibt keine maschinenlesbare Bulletin-Quelle; Citrix-Lücken kommen weiter über die CVE-Liste und NVD.

## 0.1.44 – Katalog-Genauigkeit

### Verbessert
- **Versionen wie angezeigt eintragen**: Build-Tabellen für Exchange, SQL Server, VMware Tools und GlobalProtect; Anzeigeformen von NetScaler, FortiOS, Cisco ISE/FTD, Windows, Office und Check Point werden übersetzt; vor dem Speichern „→ so wird es gewertet“.
- **Plausibilitätsprüfung**: eine Version auf keiner bekannten Linie wird mit Hinweis abgelehnt; gespeicherte, nicht mehr passende Versionen erscheinen als „Bitte prüfen“.
- **Produkte getrennt**: pfSense CE/Plus, Firefox/Firefox ESR, Jenkins LTS/Weekly, nginx/NGINX Plus.
- **„Wo steht die Version?“** für rund 20 weitere Produkte.

### Fixes
- **Falsches „nicht betroffen“ behoben** bei Exchange (CU/SU), SQL Server („2022 CU16“), SharePoint (2016/2019/SE), Java 8 („8 Update 441“), VMware Tools, GlobalProtect, HPE iLO, Acrobat, Sophos (MR), nginx/NGINX Plus und SAP.
- **Falsches „betroffen“ behoben** bei gepatchtem SharePoint 2016, NetScaler 14.1, Jenkins LTS, Firefox ESR, pfSense CE und Sophos.

## 0.1.43 – Vendor News aufgeräumt

### Verbessert
- **Eine Statuszeile statt zwei**: Handlungsbedarf (mit „Sofort“), Möglicherweise, Aktuell und Alle als vier klickbare Felder – vorher standen dieselben Zahlen in einer Zusammenfassung und in Chips.
- **Eine Werkzeugzeile**: Suche, ein „Filter“-Menü (Nur ungelesene, Stummgeschaltete zeigen, Versionen zu prüfen, Mein Team/Alle) mit Anzahl aktiver Filter, „Ansicht: …“ und ein Knopf für Kacheln oder Liste.
- **Aktive Filter als Chips** mit × zum Entfernen und „Alle N als gelesen“ für genau das, was angezeigt wird.
- **Keine Reiter mehr**: Katalog und Vorschläge über das ⋯-Menü und den Knopf „Vorschläge“ (nur bei offenen Vorschlägen); Einstellungen und „Jetzt abrufen“ für Admins im ⋯-Menü; alte Links mit `?tab=` funktionieren weiter.
- **Eine Zeile unter dem Titel** mit nächstem Support-Ende und letztem Abruf.

### Fixes
- **„Alle als gelesen“ mit „Mein Team“** markiert nur noch die Produkte des Teams statt aller gefolgten.
- **Anzahl und Wirkung von „Alle N als gelesen“ stimmen überein**, auch mit stummgeschalteten Produkten und CVEs.

## 0.1.42 – Alle CVEs beobachten, Abmelden in allen Tabs, VMware-Versionen und MFA-Nachweis

### Neu
- **Alle CVEs einer Meldung beobachten**: „Alle beobachten (N)“ in der Meldung und im Befund, „+ N weitere CVEs“ klappt die ganze Liste auf; passt nicht alles ins Limit, fragt die App, ob die ersten freien Plätze genutzt werden sollen.
- **Beobachtete CVEs nach Herkunft gruppieren**: eine Gruppe je Meldung oder Befund mit eigenen Zahlen und „Gruppe nicht mehr beobachten“; Einzelne stehen unter „Einzeln hinzugefügt“.
- **Abmelden in allen Tabs**: Abmelden, Ablauf oder Widerruf beendet die Sitzung in allen offenen Tabs, eine Warnung kurz vor dem Ablauf mit „Angemeldet bleiben“, und erneutes Anmelden nimmt die anderen Tabs mit.
- **MFA-Nachweis bei Entra**: wahlweise Conditional Access vertrauen, einen Authentication Context verlangen oder einen Nachweis im Token fordern – sonst verlangt Cobe News den eigenen zweiten Faktor.
- **Zweiter Faktor für alle**: optionaler Schalter (aus ab Werk); Leser richten dann TOTP oder einen Passkey ein.
- **VMware-Versionen wie angezeigt**: vCenter nimmt `8.0.3.00400` und Build-Nummern an, ESXi Build-Nummern, beide zeigen vor dem Speichern „→ 8.0 U3d“; „vSphere“ findet vCenter Server und ESXi.

### Verbessert
- **Bis zu 500 beobachtete CVEs** pro Person statt 200.
- **Strengere Content Security Policy**: keine eingebetteten `<style>`-Blöcke mehr.

### Fixes
- **Hintergrund-Abfragen halten die Sitzung nicht mehr offen**: Ein offener, unbenutzter Tab läuft jetzt in die Leerlauf-Abmeldung.
- **Toast-Buttons über einer offenen Schublade** („Rückgängig“, „Zur Liste“) lassen sich wieder anklicken.

### Sicherheit
- **Sperren überstehen einen Neustart**: Konto- und Adress-Sperren werden gespeichert.
- **API-Tokens höchstens ein Jahr gültig**: bestehende Tokens ohne Ablauf bekommen ein Ablaufdatum in einem Jahr („Ablauf ergänzt“).
- **Passwort-Historie**: die letzten 5 Passwörter können nicht wieder verwendet werden.

### Betrieb
- **Migrationen 0022 und 0023**: Herkunft beobachteter CVEs; Sperren, Passwort-Historie und Ablauf der API-Tokens.
- **Hinweis für Entra-Admins**: Ohne MFA-Nachweis im Token fragt Cobe News bei der nächsten Anmeldung nach dem eigenen zweiten Faktor.

## 0.1.41 – Gelesen, Stummschalten und Ansichten

### Neu
- **Gelesen und ungelesen**: Ungelesene Meldungen und Befunde haben einen Punkt und einen fetten Titel; „Nur ungelesene“, „Alle als gelesen“ (nach dem aktuellen Filter) und „Als ungelesen markieren“; Zähler an News und Vendor News in der Seitenleiste.
- **Befund wieder ungelesen bei Wichtigem**: Wird ein Befund zum Beispiel aktiv ausgenutzt, ist er wieder ungelesen.
- **Stummschalten**: Ein Produkt oder eine CVE für 7 oder 30 Tage oder bis zu einem Datum stumm schalten – nur für die eigenen persönlichen Benachrichtigungen; Team-Kanäle, Admin-Regeln und andere Personen bleiben unberührt. Übersicht und „Aufheben“ unter Benachrichtigungen → Stummschaltungen.
- **KEV trotz Stumm**: Ein aktiv ausgenutzter Befund an einem stummen Produkt bleibt sichtbar, nur die Benachrichtigung entfällt.
- **Ansichten**: Filter in News und Vendor News unter einem Namen speichern, eine als Standard setzen und per „Link kopieren“ teilen.

### Verbessert
- **News als eine Liste**: Statt der Reiter „Neu“ und „Gelesen“ gibt es eine Liste mit Ungelesen-Markierung; eine geöffnete Meldung bleibt an ihrem Platz.
- **Filter von Vendor News in der Adresse**: Status, Zusammenfassung, Suche, Ungelesen und Stumm stehen in der URL und lassen sich teilen.

### Fixes
- **Neue Konten ohne Altlasten**: Wer neu dazukommt, sieht nichts Älteres als ungelesen – auch wenn Meldungen ihre Ankunftsnummer nicht in Abrufreihenfolge bekommen haben.

### Betrieb
- **Migration 0021**: Lesestand, Stummschaltungen und Ansichten.

## 0.1.40 – Protokoll, Zustellung, Versionen prüfen und Passkeys

### Neu
- **Protokoll (Audit-Log)**: Einstellungen → Zugang & Sicherheit → Protokoll zeigt, wer wann was geändert hat – Konten, Rollen, Anmeldung, Tokens, Kanäle und Regeln, Teams, Einstellungen, Sicherungen, Katalog, Passkeys und Sitzungen –, mit Vorher/Nachher, Filtern und CSV-Export; Änderungen durch den Verzeichnis-Sync und die Kommandozeile stehen mit drin.
- **Zustellprotokoll je Kanal**: Jeder Versuch mit Ergebnis und kurzem Fehlertext, automatische Wiederholungen als Versuche einer Zustellung, „Erneut senden“ für Regel-Meldungen und eine Gesundheits-Anzeige in der Kanalliste.
- **Probelauf für Regeln**: Im Regel-Editor zeigt er vor dem Speichern, was die Regel in den letzten 1, 7 oder 30 Tagen ausgelöst hätte, und warnt, wenn ein Kanal geflutet würde.
- **ntfy, Gotify und Mattermost**: neue Kanaltypen für Regel- und Team-Kanäle.
- **Versionen prüfen**: Eingetragene Versionen, die länger als die eingestellte Frist (Standard 90 Tage) nicht bestätigt wurden, sind als „Bitte prüfen“ markiert; bestätigen einzeln oder gesammelt, Erinnerung im Wochenrückblick.
- **Produkt vorschlagen**: Leser schlagen fehlende Produkte vor, Admins übernehmen, lehnen ab oder markieren als doppelt.
- **Passkeys**: Lokale Konten melden sich mit einem Passkey an – ohne Passwort und TOTP, nur über HTTPS mit Host-Namen.
- **Meine Sitzungen**: Unter Profil & Sicherheit die eigenen Sitzungen sehen und andere Geräte abmelden; Admins können das für jedes Konto.

### Sicherheit
- **Passwort-Reset entfernt Passkeys**: Ein Reset durch einen Admin und der Notfall-Reset über die Kommandozeile entfernen auch die Passkeys des Kontos.
- **Passkey-Prüfung streng begrenzt**: Nur gängige Schlüsseltypen, Benutzer-Verifikation Pflicht, Einmal-Challenges, Grenzen pro Adresse und pro IPv6-/48-Netz.
- **Keine Geheimnisse im Protokoll**: Passwörter, Schlüssel und Tokens erscheinen nur als „geändert“, ein Test schlägt an, wenn ein neues Feld nach Geheimnis aussieht und nicht geschwärzt wird.

### Betrieb
- **Migrationen 0017 bis 0020**: Protokoll, Zustellprotokoll, Versionsprüfung und Produktvorschläge, Passkeys und Sitzungsdaten.

## 0.1.39 – Sicherheitsprüfung

### Fixes
- **Feed-Inhalt konnte die App blockieren**: Ein präparierter Feed-Eintrag brachte die Erkennung „wird ausgenutzt“ auf über eine Minute Rechenzeit pro Abruf; jetzt Bruchteile einer Sekunde.
- **Anmelde-Flut auf ein gesperrtes Konto bremste alle**: Versuche auf ein gesperrtes Konto landeten in einem gemeinsamen Zähler, der mit jeder Anfrage teurer wurde; jetzt zählen sie nur an der Adresse, und jeder Zähler ist begrenzt.
- **Zu tief verschachtelte Anfragen**: Ein Text aus tausenden öffnenden Klammern führte vor der Anmeldung zu einem Serverfehler statt zu einer Ablehnung.
- **„Alle gelesen“ mit zu großer Zahl**: führt jetzt zu einer Ablehnung statt zu einem Serverfehler.
- **Nullbyte in der Adresse**: am internen http-Port eine Ablehnung statt eines Serverfehlers.
- **Fehlende Dateien wurden ein Jahr lang zwischengespeichert**: Der Proxy markiert nur noch gefundene Dateien als dauerhaft cachebar.

### Sicherheit
- **Proxy auf nginx 1.30**: Die bisherige Reihe 1.28 bekommt keine Sicherheitskorrekturen mehr; das Image ist auf einen festen Stand gepinnt.
- **E-Mail nur an genau eine Adresse**: Eine Adresse mit Komma (etwa aus dem Verzeichnis) konnte eine Mail zusätzlich an einen zweiten Empfänger schicken; jetzt wird so eine Adresse abgelehnt.
- **Leere Schlüsseldatei wird nicht mehr benutzt**: Ist `data/secret.key` leer oder abgeschnitten, startet die App nicht, statt Geheimnisse mit einem leeren Schlüssel zu verschlüsseln.
- **Sicherheits-Header auf jeder Antwort**: auch auf Ablehnungen (fehlendes CSRF-Token, falsches API-Token); neu sind Permissions-Policy und Cross-Origin-Opener-Policy.
- **TOTP-Codes in konstanter Zeit verglichen.**
- **Geheimnisse nicht in der Konfigurations-Darstellung**: SECRET_KEY und Passwörter in Verbindungs-Adressen erscheinen nie in einer Ausgabe der Konfiguration.
- **Entwicklungswerkzeuge aktualisiert**: vite und vitest ohne bekannte Schwachstellen (nur für den Build, nicht in der App).

### Betrieb
- **Test für alle Routen**: Jede der 160 Routen wird mit ihrer Absicherung geprüft – anonym abgewiesen, Leser von Admin-Routen ferngehalten.
- **Proxy neu starten**: Für nginx 1.30 einmal `docker compose up -d proxy`.

## 0.1.38 – Beobachtete CVEs als Merkliste

### Neu
- **Beobachtete CVEs als Merkliste**: Die Seite zeigt oben Kacheln (beobachtet, aktiv ausgenutzt, ohne Fix, neu seit dem letzten Besuch), darunter Filter, Sortierung und je CVE eine Zeile mit Schwere, KEV, EPSS und Fix-Version.
- **Verlauf je CVE**: Eine aufgeklappte Zeile zeigt, was seit dem Beobachten passiert ist – Fix, KEV, EPSS-Sprung, zurückgezogenes Advisory – und darunter „Meldungen“, „Advisory öffnen“ und „Nicht mehr beobachten“ mit Rückgängig.
- **Neu seit dem letzten Besuch**: CVEs, bei denen sich seit deinem letzten Besuch etwas getan hat, sind markiert.
- **Stern an mehr Stellen**: Auch auf Meldungskarten mit einer CVE und in den Befunden der Vendor-Übersicht; nach dem Merken führt „Zur Liste“ direkt zur Zeile.
- **Handbuch „Was ist neu“**: Eine Übersicht der Funktionen seit 0.1.26 mit Links, mit einem eigenen Teil für Admins.

### Verbessert
- **Erklärung im (?)**: „Wann kommt eine Meldung?“ steht jetzt in einem kleinen Fenster statt als langer Text auf der Seite, der Hinweis zu den Benachrichtigungswegen ist eine schmale Zeile.
- **Handbuch auf dem Stand von 0.1.37**: Fehlende Abschnitte ergänzt, neue FAQ-Einträge, die Liste der Aktionen mit erneuter Bestätigung vervollständigt.

### Fixes
- **„Mein Team“ richtig beschrieben**: Hinweis und Handbuch sagen jetzt, dass der Filter die Produkte zeigt, die deine Teams an dich leiten – nicht alle Produkte deiner Teams.
- **Verlauf nur ab dem eigenen Beobachten**: Die letzte Änderung einer CVE zählt nur, was nach deinem Beobachtungsbeginn geschah.

## 0.1.37 – API-Tokens, Metriken und Rücksicherungs-Test

### Neu
- **API-Tokens**: Admins legen benannte Tokens nur zum Lesen an, mit Ablaufdatum und Widerruf, und rufen damit News, Vendor News, Produkte und Befunde per `Authorization: Bearer` ab.
- **API-Referenz**: Unter Einstellungen → API & Metriken stehen alle Token-Endpunkte als OpenAPI zum Lesen und Herunterladen bereit.
- **Metriken für Prometheus**: `/metrics` zeigt die Gesundheit der Quellen, Warteschlangen, fehlgeschlagene Zustellungen, das Alter der letzten Sicherung und das Ergebnis des Rücksicherungs-Tests.
- **Rücksicherungs-Test**: Einmal pro Woche wird die neueste Sicherung wirklich in eine eigene Wegwerf-Datenbank zurückgespielt und geprüft, das Ergebnis steht unter Sicherung & Export.

### Fixes
- **Zwei Sicherungen in einer Sekunde**: Die neuere steht jetzt auch dann oben, wenn zwei Sicherungen in derselben Sekunde entstehen, sodass das Aufräumen nie die neuere löscht.

### Sicherheit
- **Tokens nur lesend und streng begrenzt**: Ein Token darf nur GET auf die freigegebenen Endpunkte, nie zusammen mit einem Anmelde-Cookie, und gilt nur, solange sein Admin aktiv ist.
- **Test-Datenbank ohne Zugriff auf echte Daten**: Die Rolle des Rücksicherungs-Tests kann die echte Datenbank nicht einmal öffnen, und die App prüft das vor jedem Lauf.
- **Falsche Tokens pro Netz gebremst**: Falsche API-Tokens und Kalender-Adressen zählen bei IPv6 pro /64-Netz, wie die Anmeldung.

### Betrieb
- **Neue Variable POSTGRES_RESTORE_PASSWORD**: `scripts/setup-env.sh` ergänzt sie, und db-init legt damit Rolle und Datenbank für den Rücksicherungs-Test an; ohne sie bleibt der Test aus.
- **Host-Skript für den Test**: `scripts/restore-test.sh` startet den Rücksicherungs-Test per Cron und gibt die Passphrase aus einer Datei über die Standardeingabe weiter.
- **Handbuch-Kapitel API & Metriken**: Es enthält Beispiele für curl, PowerShell und `prometheus.yml` sowie fertige Alarm-Regeln.

## 0.1.36 – Dringlichkeit, Weiterleiten, Ruhezeiten, Vertretung und Wochenrückblick

### Neu
- **Dringlichkeit als Zahl**: Jeder Befund in Vendor News bekommt eine Zahl von 0 bis 100 mit Stufe (Sofort, Bald, Beobachten), die aus Schwere, EPSS, KEV, eurer Version, Fix und Alter nachvollziehbar berechnet und beim Darüberfahren aufgeschlüsselt wird.
- **Nach Dringlichkeit sortieren und filtern**: Die Übersicht zeigt die Zahl auf jeder Karte, sortiert die Liste danach, filtert mit „Sofort“ und sortiert in der Schublade die dringendsten Befunde zuerst.
- **An mein Team weiterleiten**: Leser schicken eine Meldung oder einen Befund mit kurzem Kommentar an ihr Team, und zwar in den Kanal, den ein Admin für das Team festgelegt hat.
- **Weiterleitungs-Kanal im Team**: Admins wählen im Team unter „Allgemein“ einen der bestehenden Kanäle; ohne Kanal ist Weiterleiten für das Team aus.
- **Ruhezeiten**: Jede Person kann Ruhezeiten mit Zeitzone festlegen; normale Hersteller-News werden dann gesammelt und am Ende als eine Nachricht zugestellt.
- **Dringend trotz Ruhezeit**: Kritische Meldungen, CISA-KEV-Aufnahmen, jetzt betroffene eigene Versionen und beobachtete CVEs kommen auf Wunsch trotzdem sofort.
- **Gesammelt um eine Uhrzeit**: Pro Weg lässt sich wählen, ob Meldungen sofort oder einmal täglich zu einer festen Uhrzeit kommen.
- **Abwesenheit mit Vertretung**: Wer abwesend ist, kann eine Vertretung aus dem eigenen Team wählen, die in der Zeit die Hersteller-News der eigenen Produkte bekommt.
- **Wochenrückblick per E-Mail**: Admins können pro Team eine kurze wöchentliche E-Mail einschalten, die Mitglieder für sich selbst zuschalten.

### Verbessert
- **Hersteller-News meiner Produkte**: Die Seite ist in Unterreiter aufgeteilt (Wege & Inhalte, Ruhezeiten, Abwesenheit, Wochenrückblick) und bleibt dadurch übersichtlich.
- **Team-Mitglieder**: Die Mitgliederliste zeigt, wer abwesend ist und wer vertritt, und Admins können Abwesenheiten dort eintragen.

### Sicherheit
- **Weiterleiten ohne eigenes Ziel**: Leser können nie selbst eine Adresse oder einen Kanal angeben, der Kommentar bleibt in jedem Kanal reiner Text ohne aktive Links oder Erwähnungen, und pro Person gehen höchstens 10 Weiterleitungen pro Stunde raus.

## 0.1.35 – Beobachtete CVEs in der Seitenleiste

### Verbessert
- **Beobachtete CVEs als eigene Seite**: Die Liste steht jetzt als eigener Punkt in der Seitenleiste unter News und Vendor News statt versteckt in den Einstellungen; alte Links, auch aus verschickten Benachrichtigungen, führen dorthin.

### Fixes
- **Menü auf dem Handy**: Das Seitenleisten-Menü schließt sich jetzt, wenn man einen Eintrag antippt oder die Seite wechselt, statt die neue Seite zu verdecken.

## 0.1.34 – CVE beobachten, EOL-Vorwarnung und Kalender-Feed

### Neu
- **CVE beobachten**: Einzelnen CVEs per Stern oder unter Einstellungen → Benachrichtigungen folgen und per E-Mail, Desktop oder Teams hören, wenn ein Fix erscheint, die CVE in CISA KEV landet, ihr EPSS deutlich steigt oder ein Advisory zurückgezogen wird.
- **EOL-Vorwarnung**: Für jede eingetragene Version kommt 90 und 30 Tage vor dem Support-Ende und beim Ablauf je eine Meldung, über Regeln mit „Versionen & EOL“ und die persönlichen Wege.
- **Kalender-Feed (iCal)**: Das Support-Ende eurer Versionen lässt sich mit einer geheimen Adresse in Outlook & Co. abonnieren, mit Erinnerung 90 und 30 Tage vorher.

### Verbessert
- **Persönliche Wege ohne Team**: Wer eine CVE beobachtet, kann seine persönlichen Wege auch ohne Team einschalten.
- **Schnellere CVE-Suche**: Ein neuer Index findet die Advisories zu einer CVE, ohne alle Datensätze zu lesen.

### Sicherheit
- **Kalender-Adresse geschützt**: Die Adresse wird nur einmal angezeigt, nur als Hash gespeichert, ist widerrufbar, gilt nur für aktive Konten, ist begrenzt abrufbar und steht in keinem Protokoll.

## 0.1.33 – Advisory-Änderungen, dauerhaft sperren und Rolle sofort entziehen

### Neu
- **Advisory-Änderungen**: Ändert ein Hersteller ein Advisory nachträglich (neue Fix-Version, andere Schwere, größerer Bereich, KEV, zurückgezogen), zeigt Vendor News das als Revision mit einer kurzen Liste, was sich geändert hat.
- **Wirkung auf eure Versionen**: Ändert eine Revision die Bewertung einer eingetragenen Version, zum Beispiel von „nicht betroffen“ auf „betroffen“, steht das ganz oben und rot.
- **Reiter „Änderungen“**: Im Produkt stehen alle Revisionen seiner Advisories, neueste zuerst, und am Befund und auf der Kachel ein Hinweis „Geändert“ mit Datum.
- **Regelart „Advisory geändert“**: Regeln können Änderungen an Advisories an Mail, Teams, Slack, Discord und Telegram melden; bestehende Regeln bekommen sie nicht automatisch.
- **Advisory geändert auch persönlich**: Unter „Hersteller-News meiner Produkte“ lässt sich „Advisory geändert“ zuschalten; ab Werk ist es aus, der Schwere-Filter gilt auch dafür.
- **Dauerhaft sperren**: Admins können auch ein Konto dauerhaft sperren, das der Abgleich oder Teams schon ausgeschaltet hat, und die Sperre wieder aufheben – danach entscheidet wieder der Abgleich.
- **Klare Gründe in der Benutzerliste**: Die Markierung zeigt, ob ein Admin das Konto gesperrt hat oder ob es automatisch aus ist (z. B. „Kein Team mehr“, „Keine Rollen-Gruppe mehr“).

### Verbessert
- **Meldungen mit Details**: Unter einer Meldung steht jetzt, wie sich das Advisory dahinter verändert hat.

### Sicherheit
- **Rolle sofort entziehen**: Beim Entfernen einer Rollen-Zuordnung werden die Betroffenen sofort neu bewertet; wer seine Rolle verliert oder zum Leser wird, wird gleich abgemeldet statt erst beim nächsten Abgleich.
- **Anmeldeart ausschalten beendet Sitzungen**: Wer AD/LDAP oder Entra ID ausschaltet, beendet auf Wunsch (Standard: an) sofort alle Sitzungen dieser Konten; das eigene Konto kann sich dabei nicht aussperren.

## 0.1.32 – Große Teams, IPv6-Sperre pro Netz, HSTS und Vendor-Übersicht

### Verbessert
- **Persönliche Benachrichtigungen für große Teams**: Bei sehr vielen Empfängern verteilt Cobe News den Versand auf mehrere kurze Runden (höchstens 2000 Nachrichten und etwa 30 Sekunden je Runde), wer am längsten wartet, kommt zuerst dran.
- **Hintergrundrunde bleibt schnell**: Der Versand der persönlichen Benachrichtigungen prüft und schreibt jetzt viele Personen auf einmal und hält die Datenbank nur noch kurz fest, sodass News, Vendor News und Push nicht mehr minutenlang warten.
- **Vendor-Übersicht lädt einmal**: Mit „Mein Team“ lädt die Seite die Gesamtliste nicht mehr nur für die Zahl im Tab und zeigt sie beim Öffnen auch nicht mehr kurz an.

### Sicherheit
- **IPv6-Sperre pro Netz**: Fehlversuche von IPv6-Adressen zählen und sperren jetzt pro /64-Netz, damit ein Angreifer nicht einfach die Adresse wechseln kann.
- **HSTS nur für Hostnamen**: HSTS wird nicht mehr an localhost oder IP-Adressen gesendet, damit der Notzugang über http://localhost:8096 nicht dauerhaft auf https umgeleitet wird.

## 0.1.31 – Gruppen aus der Rollen-Zuordnung, Prüfung auf Fehler und Sicherheit

### Verbessert
- **Gruppen aus der Rollen-Zuordnung**: Beim Binden einer Gruppe an ein Team stehen die Gruppen aus *Benutzer & Rollen → Rollen-Zuordnung* schon oben zur Auswahl, mit ihrer Rolle daneben. Gruppen, die schon am Team hängen, fehlen dort.
- **Suche filtert mit**: Der Suchtext filtert auch diese Gruppen; die Treffer aus dem Verzeichnis stehen darunter, ohne Doppelte.
- **Teams-Liste erneut laden**: „Erneut laden“ lädt jetzt auch die Teams-Einstellungen nach, wenn sie nicht geladen werden konnten.

### Fixes
- **CSAF-Bereiche mit mehreren Intervallen**: Ein Versionsbereich mit mehreren Intervallen, Linien oder Versionen zählt jetzt ganz, vorher nur sein letzter Teil, sodass betroffene Versionen als „nicht betroffen“ galten.
- **CVE-Status „unknown“**: Eine Version, die der Hersteller mit unbekanntem Status nennt, gilt jetzt als „möglich“ statt als „nicht betroffen“.
- **Maven-Milestones**: Versionen wie 7.0.0-M1 gelten jetzt als Vorabversion vor 7.0.0, sodass OSV-Bereiche ab einem Milestone die Release-Version nicht mehr auslassen.
- **cvelist-Nachladen**: CVEs mit vorhandenem cvelist-Datensatz verdrängen ältere, noch ungefragte CVEs nicht mehr dauerhaft.
- **OSV-Advisory ohne Paketbereich**: Liefert OSV keinen Paketbereich mehr, entfällt der gespeicherte Advisory, statt mit alten Bereichen weiter zu entscheiden.
- **Teams während des Ladens ausgeschaltet**: Ein laufender Gruppen-Ladevorgang schaltet die gerade deaktivierten Konten nicht mehr wieder ein.
- **Team während des Ladens gelöscht**: Ein gelöschtes Team bricht den Ladevorgang der anderen Teams nicht mehr ab.
- **Mitgliederliste nach dem Laden**: Die Mitglieder eines Teams erscheinen jetzt sofort, wenn eine Gruppe fertig geladen ist.
- **Mitglieder-Seite hinter dem Ende**: Werden Mitglieder entfernt, springt die Liste auf die letzte vorhandene Seite statt leer zu bleiben.
- **Test-Knopf für Teams-Benachrichtigungen**: Der Test verwirft keine ungespeicherten Änderungen mehr, er wartet aufs Speichern.
- **Quelle entfernen**: Die Rückfrage nennt eine einzelne Nachricht jetzt in der Einzahl.

### Sicherheit
- **Adressen in Zahlenform**: Ziele wie `2852039166`, `0x7f000001`, `127.1` oder `localhost` werden jetzt auch mit Proxy als gesperrte Adresse erkannt, auch bei Weiterleitungen von Feeds.
- **Desktop-Auswahl begrenzt**: Jeder Quelleneintrag der Desktop-Benachrichtigungen darf höchstens 64 Zeichen lang sein.

## 0.1.30 – Wer bekommt was: Produkte pro Person und persönliche Benachrichtigungen

### Neu
- **Wer bekommt was**: Im Team legt ein Admin pro Produkt fest, ob alle Mitglieder seine Vendor News bekommen oder nur ausgewählte Personen – etwa „Anna und Ben bekommen Palo Alto, Anna und Cem bekommen Cisco“.
- **Auswahl aus dem Team**: Ausgewählte Personen stehen als Chips am Produkt und kommen über eine Suche in den Mitgliedern dazu. Wählbar sind nur Mitglieder; ist niemand gewählt, warnt die Seite.
- **Unter Mitglieder sichtbar**: Bei jeder Person im Team steht, welche Produkte sie bekommt.
- **Hersteller-News meiner Produkte**: Unter *Einstellungen → Benachrichtigungen* lässt sich jede Person die Vendor News ihrer Produkte selbst schicken – per E-Mail an die eigene Adresse, als Desktop-Push an die eigenen Browser oder in Microsoft Teams.
- **Eigener Teams-Webhook**: Für Microsoft Teams legt die Person in Teams einen Workflows-Webhook an, fügt die URL ein und schickt eine Testkarte.
- **Filter pro Person**: Schwachstellen und/oder Versionen & EOL, Schwachstellen ab einer Schwere – mit denselben Stufen wie bei den Regeln.
- **Zustand pro Weg**: Unter jedem Weg steht, wann zuletzt etwas zugestellt wurde, oder der letzte Fehler mit dem nächsten Versuch.
- **Freigabe durch den Admin**: Unter *Einstellungen → Teams → Einstellungen* gibt ein Admin E-Mail, Desktop und Microsoft Teams einzeln frei. Jeder Weg ist standardmäßig aus.

### Verbessert
- **Nur Neues, genau einmal**: Persönliche Benachrichtigungen bringen nur, was nach dem Einschalten und nach der Zuteilung des Produkts dazukommt, nie die erste Prüfung eines Produkts. Jede Meldung kommt pro Weg höchstens einmal, auch nach einem Neustart.
- **Gesammelt statt einzeln**: Mehrere Meldungen einer Runde kommen als eine Mail, eine Teams-Karte oder ein Push; höchstens 100 pro Person und Runde.
- **Wiederholung wie bei Kanälen**: Lehnt der Empfänger ab, versucht Cobe News es mit wachsender Pause erneut; nach einem Fehler, bei dem die Nachricht angekommen sein könnte, nicht.
- **Austritt räumt auf**: Wer ein Team verlässt, verliert dort auch seine Produkt-Auswahl.

### Sicherheit
- **Nur Microsoft-Adressen**: Ein persönlicher Teams-Webhook muss https auf `*.logic.azure.com`, `*.powerplatform.com` oder `*.webhook.office.com` sein und eine öffentliche Adresse haben; `WEBHOOK_PRIVATE_NETS` gilt dafür nie.
- **URL verschlüsselt**: Die Webhook-URL wird verschlüsselt gespeichert und nie zurückgegeben – die Seite zeigt nur den Host.
- **Nur die eigenen Einstellungen**: Jede Person ändert nur ihre eigenen Benachrichtigungen; wer was bekommt, legen nur Admins fest.

### Betrieb
- **Datenbank**: Die Migration 0008 legt nur neue Tabellen an und ist auf jeder Datenbankgröße sofort fertig. Sicherung und Wiederherstellung nehmen sie mit.

## 0.1.29 – Konten nach dem Team-Austritt deaktiviert

### Verbessert
- **Kein Team mehr, kein aktives Konto**: Wer über ein Team geladen wurde, sich nie angemeldet hat und in keiner Team-Gruppe mehr ist, wird automatisch deaktiviert. Unter *Benutzer* steht dann „Kein Team mehr“.
- **Teams ausschalten deaktiviert geladene Konten**: Schaltet ein Admin Teams aus, werden geladene Konten, die sich nie angemeldet haben, sofort deaktiviert („Teams ausgeschaltet“).
- **Wieder dabei, wieder aktiv**: Kommt die Person zurück in eine Team-Gruppe oder wird Teams wieder eingeschaltet, ist das Konto nach dem nächsten Laden wieder aktiv. Eine Sperre durch einen Admin bleibt bestehen.
- **Keine Begrüßung nach dem Austritt**: Ist ein Konto deaktiviert, bevor die Begrüßungs-E-Mail verschickt wurde, geht sie nicht mehr raus.

## 0.1.28 – Teams

### Neu
- **Teams**: Unter *Einstellungen → Teams* fasst ihr Personen zu Teams zusammen. Teams ist standardmäßig aus – solange es aus ist, ändert sich für niemanden etwas.
- **Gruppen binden**: Ein Team hängt an einer oder mehreren Gruppen aus AD/LDAP oder Entra ID. Binden und Lösen einer Gruppe und das Ein- und Ausschalten von Teams verlangen eine erneute Bestätigung.
- **Mitglieder sofort da**: Beim Binden werden die Mitglieder der Gruppe sofort geladen, auch die aus verschachtelten Gruppen. Der stündliche Abgleich hält sie aktuell; wer aus der Gruppe fällt, verlässt das Team.
- **Unter Benutzer sichtbar**: Geladene Personen stehen gleich in der Benutzerliste, als „Noch nie angemeldet“, bis sie sich zum ersten Mal anmelden. Dort steht auch, in welchen Teams jemand ist.
- **Leser über ein Team**: Eine Team-Gruppe gibt die Rolle Leser. Ist jemand auch in einer Admin-Gruppe, bleibt er Admin.
- **Sperren bleibt**: Ein Konto, das ein Admin ausschaltet – auch eines, das sich nie angemeldet hat –, schaltet weder das Laden noch der Abgleich wieder ein.
- **Lokale Konten im Team**: Lokale Konten fügt ein Admin von Hand zu einem Team hinzu.
- **Produkte je Team**: Gefolgte Produkte lassen sich einem oder mehreren Teams zuordnen.
- **Regeln für ein Team**: Eine Benachrichtigungsregel lässt sich auf die Produkte von Teams beschränken. Ein neu zugeordnetes Produkt meldet sie ab dann, nicht seine älteren Ereignisse.
- **„Mein Team / Alle“ in Vendor News**: Wer in einem Team ist, sieht in der Übersicht wahlweise nur die Produkte seiner Teams. Die Wahl merkt sich der Browser pro Person.
- **Willkommens-Mail**: Auf Wunsch (standardmäßig aus) bekommt jede neu geladene Person genau eine E-Mail mit der Adresse von Cobe News, nie ein Passwort. Wer keine E-Mail-Adresse hat, wird übersprungen und in der Benutzerliste markiert.

### Betrieb
- **Entra-Berechtigungen**: Für Entra-Gruppen braucht Teams `GroupMember.Read.All` und `User.Read.All` als Anwendungsberechtigungen – dieselben wie für den stündlichen Abgleich, keine neue. Fehlt eine, sagt die Gruppe welche.
- **Große Gruppen**: Mitglieder werden seitenweise gelesen und in Paketen von 500 geschrieben; auch 5000 Mitglieder halten weder Datenbank noch Server lange auf.
- **Datenbank**: Die Migration 0007 legt nur neue Tabellen an und ist auf jeder Datenbankgröße sofort fertig.

## 0.1.27 – Cisco-Hinweise auch für Duo und Splunk

### Verbessert
- **Cisco-Hinweise auch für Duo und Splunk**: Die CSAF-Hinweise von Cisco bewerten jetzt auch die Produkte „Cisco Duo“ und Splunk – egal, ob Cisco sie im Hinweis unter Cisco oder unter Splunk führt. Folgt ihr nur einem Duo- oder Splunk-Produkt, liest Cobe News die Cisco-Hinweise ebenfalls.

## 0.1.26 – Weitere Quellen, Dokumentation und sichere Webhook-Ziele

### Neu
- **Hinweise direkt von Siemens, Cisco und Schneider Electric**: Folgt ihr einem Produkt dieser Hersteller, liest Cobe News deren CSAF-Hinweise selbst – nicht mehr nur die, auf die eine Meldung zeigt. Gefunden wird der Anbieter über die Liste des BSI oder die Standard-Adresse des Herstellers.
- **Nur öffentliche Hinweise**: Gelesen werden nur Hinweise mit TLP:CLEAR bzw. TLP:WHITE; die Prüfsumme jedes Dokuments wird verglichen, wo der Hersteller eine anbietet.
- **Neue CVEs schneller**: Dreimal am Tag und einmal nach Tageswechsel kommen die geänderten Einträge der offiziellen CVE-Liste (cvelistV5) – nur die Änderungsdatei, nie die ganze Liste. Damit stehen neue Lücken eurer Produkte da, bevor die NVD sie analysiert hat.
- **Betroffene Versionen, wo die NVD noch nichts sagt**: Für Befunde und Meldungen, deren CVE die NVD noch nicht analysiert hat, holt Cobe News den CVE-Eintrag einzeln und nutzt die Angaben des Herstellers und die Einstufung der CISA (CVSS, SSVC, KEV).
- **EPSS**: Bei Befunden und in der Meldung steht, wie wahrscheinlich eine Lücke in den nächsten 30 Tagen ausgenutzt wird. Die Schublade eines Produkts kann die Befunde danach sortieren.
- **Fix-Versionen aus OSV**: Für Open-Source-Produkte wie Tomcat, Jenkins, Django oder Kubernetes ergänzt OSV die betroffenen und behobenen Versionen und klärt manches „möglicherweise betroffen“.
- **Unter-Reiter „Weitere Quellen“**: In *Integrationen → Vendor News* lässt sich jede dieser Quellen einzeln abschalten. Dort steht auch, was dabei nach außen geht – nur öffentliche Adressen bzw. CVE-Nummern.
- **Gesundheit**: Die neuen Quellen stehen unter *Integrationen → Gesundheit* als eigene Art „Weitere Quelle“, jeder CSAF-Anbieter mit eigener Zeile in der Schublade.
- **Dokumentation**: Im Benutzermenü steht jetzt „Dokumentation“ – ein Handbuch auf Deutsch und Englisch zu allen Bereichen, von den News bis zur Sicherung.
- **„Hilfe“-Links**: Die Einstellungen verweisen an den passenden Stellen direkt auf den Abschnitt im Handbuch.
- **Erklärungen**: EPSS, CSAF, TLP, SSVC und OSV haben einen Tooltip.
- **Mehr Fachbegriffe im Handbuch**: PKCE, UPN, Bedingter Zugriff, Gruppen-Überlauf, Release-Linie, Hauptschlüssel, SSRF, SAN und PFX werden beim Darüberfahren erklärt.

### Verbessert
- **Keine doppelten Hinweise**: Kommt derselbe Hinweis aus einer Meldung und vom Hersteller, steht er nur einmal da und wird nur einmal gemeldet.
- **Kein Schwall beim Update**: Was ein Hersteller beim ersten Abruf mitbringt und älter als 7 Tage ist, steht auf der Seite, wird aber nicht verschickt. Jüngere Hinweise werden wie immer gemeldet.
- **Cisco ASA und FTD**: Hinweise mit den neuen Produktnamen „Cisco Secure Firewall …“ werden erkannt.
- **Abgeschaltete Quelle zählt nicht mehr**: Schaltet ihr eine der weiteren Quellen ab, fließen ihre gespeicherten Einträge nicht mehr in die Bewertung ein. Wieder eingeschaltet, zählen sie sofort wieder.
- **Ein hängender Hinweis hält nichts auf**: Antwortet ein einzelnes Dokument eines Herstellers gerade nicht, versucht Cobe News es später erneut und liest die übrigen trotzdem.
- **Keine CVE-Änderungen verloren**: Fehlt die Tagesdatei der CVE-Liste kurz nach Mitternacht noch, wartet Cobe News bis zum Morgen auf sie, statt die letzte Stunde des Tages auszulassen.
- **Eine kaputte Tagesdatei blockiert nicht**: Ist eine Datei der CVE-Liste zu groß oder beschädigt, wird nur sie übersprungen; die übrigen kommen weiter.
- **Neue Webhooks ohne Proxy**: „Über den Proxy“ ist bei neuen Webhooks aus – im Formular wie über die API. Bestehende Kanäle behalten ihre Einstellung.
- **Header-Name wie auf dem Server geprüft**: Das Formular lehnt dieselben Header-Namen ab wie der Server und sagt, welche Zeichen erlaubt sind.
- **Abgelaufenes Entra-Clientgeheimnis**: Lehnt Microsoft das Geheimnis ab, sagt Cobe News das jetzt – und dass ein lokaler Administrator oder das Notfallkonto das neue eintragen muss.
- **Hinweise in den Einstellungen stimmen**: Wo man das eigene Konto findet, wo die Rollen-Zuordnung steht und was der Export enthält, ist jetzt richtig beschrieben.
- **Verweise aufs Handbuch**: Wo Texte bisher auf die README verwiesen (cron-Sicherung, Katalog-Korrektur), führt jetzt ein Link zum Abschnitt im Handbuch.

### Fixes
- **Bestätigung mit Passwort und Code immer obenauf**: Die Abfrage liegt jetzt immer über einer offenen Schublade oder einem Dialog und ist sofort bedienbar.
- **„Verbindung testen“ meldet sich**: Bei AD/LDAP und Entra ID zeigt der Test sein Ergebnis jetzt als Meldung an.
- **Fehlgeschlagene CVE-Abfrage nicht für eine Woche gemerkt**: War GitHub kurz nicht erreichbar, fragt Cobe News den CVE-Eintrag in der nächsten Runde erneut.
- **Zurückgezogene OSV-Einträge**: Einträge, die OSV zurückgezogen hat, werden nicht mehr verwendet.
- **Merkwürdige Zeitstempel**: Ein Hinweis mit einem Datum weit in der Zukunft hält das Lesen eines Herstellers nicht mehr an.
- **Beschädigte Einträge sind ein Lesefehler**: Ein kaputter Eintrag in einer CVE-Datei oder einer Liste eines Herstellers wird übersprungen, statt die ganze Runde scheitern zu lassen.

### Sicherheit
- **Hersteller sprechen nur für die eigenen Produkte**: Ein CSAF-Hinweis von Siemens, Cisco oder Schneider Electric bewertet nur Produkte dieses Herstellers – nie die eines anderen.
- **Kein Hinweis überschreibt einen fremden**: Ein Hersteller kann keinen Hinweis eines anderen Herstellers oder des BSI ersetzen; Dokumente, die nicht vom Hersteller selbst stammen, werden abgelehnt.
- **Prüfsumme wird nicht übersprungen**: Nennt ein Hersteller eine Prüfsumme, die gerade nicht abrufbar ist, wird das Dokument erst übernommen, wenn sie geprüft ist.
- **Umleitungen und Links bleiben beim Hersteller**: Weiterleitungen auf fremde Adressen werden nicht befolgt, und der Link zum Hinweis zeigt nur auf eine Adresse des Herstellers.
- **Große CVE-Dateien sprengen den Speicher nicht**: Cobe News behält beim Lesen nur, was eure Produkte betrifft, und prüft die Größe einer Datei, bevor es sie öffnet.
- **Sichere Webhook- und SMTP-Ziele**: Loopback (127.0.0.1), Link-Local mit der Metadaten-Adresse von Cloud-Anbietern (169.254.169.254), „jede Adresse“ (0.0.0.0) und Multicast sind jetzt immer gesperrt – auch wenn sie in `WEBHOOK_PRIVATE_NETS` oder `SMTP_ALLOW_INTERNAL` stehen. Private Adressen, das eigene Docker-Netz und der Docker-Host lassen sich dort weiter freigeben.
- **Handbuch nach Rolle**: Die Kapitel für Administratoren sieht nur, wer Administrator ist.
- **Handbuch ohne HTML**: Die Texte werden von einem eigenen, strengen Markdown-Leser dargestellt – HTML darin wird nie ausgeführt.

### Betrieb
- **Neue ausgehende Hosts**: `wid.cert-bund.de`, `cert-portal.siemens.com`, `www.cisco.com` und `www.se.com` (nur mit gefolgtem Produkt des Herstellers), `api.github.com`, `github.com` und `raw.githubusercontent.com` (CVE-Liste), `api.first.org` (EPSS) und `api.osv.dev` (OSV).
- **Wenig Datenverkehr für die CVE-Liste**: Etwa 10 MB am Tag statt rund 50 MB, eine Änderung kommt spätestens nach etwa 7,5 Stunden an.
- **Datenbank**: Eine neue Tabelle für EPSS; das Update legt sie von selbst an. Alte Einträge einzelner CVE-Abfragen werden nach 30 Tagen aufgeräumt.
- **Handbuch im Repository**: Die Texte liegen in `docs/handbuch` und werden im Image unter `/srv/handbuch` mitgeliefert.
- **`SQLITE_IMPORT` wirkt**: `docker-compose.yml` reicht die Einstellung jetzt an die App weiter.
- **Beispiel für `CA_FILE` korrigiert**: Die Datei liegt unter `./data/ca.pem`, eingetragen wird `/data/ca.pem`.
- **Beispiel für `TRUSTED_PROXIES` korrigiert**: Für einen eigenen Proxy auf dem Host ist es das Gateway des Netzes `edge` (`172.31.250.1`), nicht `172.17.0.1`.
- **HSTS richtig beschrieben**: Die README sagt jetzt, dass HSTS auch mit `TLS_MODE=external` gesendet wird.

## 0.1.25 – Richtiger Hinweis zu internen Webhook-Zielen

### Fixes
- **Hinweis im Webhook-Kanal korrigiert**: Der Kasten „So richtest du ihn ein“ sagte noch, interne Ziele im Firmennetz seien erlaubt. Seit 0.1.22 gehen interne Adressen nur, wenn sie in `WEBHOOK_PRIVATE_NETS` in der `.env` stehen – das steht jetzt dort.
- **Fehlermeldung beim Speichern eines Kanals vollständig**: Ist das Ziel gesperrt, nennt die Meldung jetzt auch den Docker-Host und dass private Adressen über `WEBHOOK_PRIVATE_NETS` freigegeben werden.

## 0.1.24 – Sicherung im Hintergrund, stärkere Passphrase, gehärteter Datenbank-Container

### Verbessert
- **„Jetzt sichern“ läuft im Hintergrund**: Die Seite zeigt „Sichert …“ und seit wann, fragt nach, bis die Sicherung fertig ist, und meldet dann das Ergebnis. Bisher kam bei großen Datenbanken „Fehler: http_504“, obwohl die Sicherung weiterlief.
- **Laufende Sicherung sichtbar**: Läuft gerade eine Sicherung per Befehl oder cron, zeigt die Seite das ebenfalls an.
- **Fehler der Sicherung auf Deutsch und Englisch**: Eine gescheiterte Sicherung nennt den Grund in der eingestellten Sprache, die technische Meldung steht klein darunter.
- **Befehl zum Wiederherstellen einer verschlüsselten Sicherung**: Für eine `.tar.enc` fragt der angezeigte Befehl die Passphrase ab, ohne sie anzuzeigen.

### Fixes
- **Abgelehnte zweite Sicherung ist kein Fehlschlag**: Wurde „Jetzt sichern“ abgelehnt, weil schon eine Sicherung lief, stand die Sicherung als „Fehlgeschlagen“ da.
- **„Letzte Sicherung“ nach einer Wiederherstellung**: Sie zeigt jetzt die Sicherung, die direkt vor der Wiederherstellung angelegt wurde, nicht mehr den alten Stand aus der eingespielten Datei.

### Sicherheit
- **Weniger Sicherungen aufbewahren und Export nur nach erneuter Bestätigung**: Beides braucht jetzt die Bestätigung mit Passwort und Code wie die Benutzerverwaltung.
- **Stärkere Ableitung des Schlüssels aus der Passphrase**: Neue verschlüsselte Sicherungen nutzen einen deutlich aufwendigeren Schlüssel. Ältere Sicherungen lassen sich weiter öffnen. Eine Passphrase muss mindestens 12 Zeichen haben.
- **Feste Basis-Images**: Die verwendeten Images sind mit ihrem Digest festgeschrieben.
- **Gehärteter Datenbank-Container**: Er läuft schreibgeschützt und ohne zusätzliche Rechte.

### Entfernt
- **Einstellung `ADMIN_PASSWORD`**: Sie wurde gelesen, aber nie verwendet.

### Betrieb
- **Datenbank-Container startet beim Update neu**: Wegen der Härtung wird er einmal neu erstellt; die Daten bleiben im Volume.

## 0.1.23 – Viele Fehler behoben: Vendor News, Benachrichtigungen, News und Bedienung

### Verbessert
- **Vendor News: Folgen geht schneller**: Beim Folgen eines Produkts liest Cobe News nur noch die Hinweise, die es betreffen können (bei 60 000 NVD-Einträgen 0,1–0,2 s statt rund 1 s).
- **Passende News**: Meldungen mit einer CVE des Produkts erscheinen immer, auch wenn viele Meldungen den Namen nur als Wortteil enthalten („Git“ in „Digital“). Namen zählen nur noch als ganzes Wort.
- **Zielversion**: Die empfohlene Version wird gegen alle bekannten Lücken des Produkts geprüft. Ist sie selbst betroffen, nimmt Cobe News eine spätere Version derselben Linie oder sagt es dazu.
- **Katalog-Pflege**: Die höchstens 20 NVD-Anfragen pro Stunde verteilen sich über die Stunde und zählen auch über einen Neustart hinweg.
- **Beispielversionen**: Kein Beispiel im Katalog gilt mehr als „ungenau“. Echte Builds für Veeam Backup for Microsoft Azure, for Google Cloud und das Management Pack, mit Hinweis auf den Appliance-Build.
- **„Schwere“-Filter mit der Tastatur**: In der Auswahl der Schweregrade auf der News-Seite wandern die Pfeiltasten durch die Liste, Enter oder Leertaste wählen, Escape schließt sie wieder.
- **Umzug von SQLite von Hand**: `migrate-sqlite` klappt jetzt auch, wenn die App schon einmal gestartet ist. Was der Start von selbst anlegt (eingebaute Quellen, offenes Setup), macht den Daten der Datei Platz.
- **Benutzer & Rollen auf dem Handy**: Name, Mail und letzte Anmeldung stehen vollständig da, Rolle, Aktiv-Schalter und Menü in einer eigenen Zeile.

### Fixes
- **Eine Quelle je Adresse**: Wird dieselbe Feed-Adresse gleichzeitig mehrfach hinzugefügt, entsteht nur noch eine Quelle; die anderen Versuche bekommen „gibt es schon“. Schon doppelt angelegte Quellen werden beim Update zusammengeführt, mit ihren Meldungen, Regeln und Desktop-Einstellungen.
- **„Alle als gelesen“ nur für das Angezeigte**: Eine Meldung, die nach dem Laden der Liste eintrifft, bleibt neu, statt ungesehen mit als gelesen markiert zu werden.
- **Ungültige Zeitangaben in Anfragen**: Ein Blätter-Zeiger oder Zeitpunkt weit außerhalb des Kalenders gibt jetzt eine klare Ablehnung statt eines Serverfehlers.
- **Umzug von SQLite mit Steuerzeichen**: Werte mit Zeichen, die PostgreSQL nicht speichern kann, werden ohne diese Zeichen übernommen; die Ausgabe nennt, wie viele es je Tabelle waren.
- **Vendor News: Änderung während der Auswertung**: Eine Version, die während einer Runde korrigiert wird, bleibt ein stiller Ausgangspunkt (bisher kamen alle ihre Lücken als Benachrichtigung). Eine gelöschte Version beendet die Runde nicht mehr.
- **Fortinet-Hinweise nicht mehr verloren**: Brach ein Abruf mittendrin ab oder wurde die Obergrenze erreicht, wurden die restlichen Hinweise erst nach einer Änderung des Feeds geholt. Jetzt kommen sie beim nächsten Lauf.
- **NVD-Änderungen an älteren CVEs**: Bei Produkten mit sehr vielen CVEs gingen Änderungen an älteren Einträgen beim wöchentlichen Komplettabruf verloren.
- **„Update verfügbar“ bei SQL Server und Co.**: Auch wenn die neueste Version einen Zusatz trägt (z. B. „CU27+GDR“), wird ein Update erkannt.
- **Hinweis „betrifft deine Systeme“** an einer Meldung bewertet kurze Versionen wie „7.4“ wie Vendor News.
- **„Quellen mit Fehlern“** zählt keine Fehler von Produkten mehr, denen nicht mehr gefolgt wird.
- **Eigenes Produkt**: Wird ein eigenes Produkt während einer Abrufrunde hinzugefügt, behält es seine gefundenen Hinweise.
- **Hinweise ohne CVE** können jetzt auch als „jetzt aktiv ausgenutzt“ gemeldet werden.
- **Versionskarte**: Neben „1 betrifft diese Version“ steht nicht mehr das grüne „Aktuell“, sondern „Neuester Stand der Linie“ mit Erklärung.
- **Web Push: kein doppelter Push mehr**: Meldete sich ein Browser während einer Runde ab, bekamen alle anderen Browser dieselben Meldungen in der nächsten Runde noch einmal. Jetzt wird jeder Browser für sich gespeichert.
- **Zwei Tabs, ein Browser**: Schalten zwei Tabs gleichzeitig Desktop-Benachrichtigungen ein, gibt es keinen Fehler 500 mehr.
- **Kanal repariert, während eine Runde läuft**: Speichert ein Admin eine neue Adresse, während die Runde noch an die alte sendet, überschreibt deren Fehler die Korrektur nicht mehr (keine lange Pause, kein alter Fehler).
- **Zeilenumbruch im Namen**: Regel- und Kanalnamen dürfen keine Zeilenumbrüche mehr enthalten. Ein Umbruch aus einem Produkt- oder Versionsnamen wird im Betreff zum Leerzeichen. Bisher scheiterte jede Mail des Kanals und wurde endlos wiederholt.
- **Fremde Sperre blockiert nicht mehr den Besitzer**: Hat jemand anderes ein Konto durch Fehlversuche gesperrt, kann die angemeldete Person ihr Passwort und TOTP trotzdem ändern.
- **Regel-Schalter**: Ein zweiter Klick, bevor der erste gespeichert ist, meldet nicht mehr fälschlich „Inzwischen von jemand anderem geändert“.
- **„Aktuellen Stand laden“** baut Regel und Kanal jetzt aus dem wirklich neuen Stand – vorher wurde danach erneut abgelehnt.
- **E-Mail-Server**: Hat ein anderer Admin den Server inzwischen gespeichert, zeigt die Schublade den Hinweis mit „Aktuellen Stand laden“ (wie bei Kanälen und Regeln), statt jedes weitere Speichern abzulehnen.
- **Web Push: verständliche Fehler** statt Codes wie `push_failed` oder `invalid_keys`, mit Grund.
- **Barrierefreiheit**: nur noch ein Hauptbereich (`main`) je Seite.

### Sicherheit
- **AD-Sperre vor der Anmeldung am DC**: Ein in Cobe News gesperrtes AD-Konto wird nicht mehr am Domänencontroller geprüft, egal in welcher Schreibweise der Name eingegeben wird.
- **Admin-Konten ein- oder ausschalten und deren E-Mail ändern** braucht jetzt die erneute Bestätigung (wie die Rolle).
- **Klick auf eine Benachrichtigung** öffnet nur Seiten von Cobe News, auch bei ungewöhnlich geschriebenen Pfaden.
- **Robustere Auswertung von Herstellerdaten**: Unerwartet aufgebaute Einträge legen keine Quelle mehr lahm.
- **NVD-API-Schlüssel** wird nie an eine Weiterleitung mitgeschickt.
- **Daten von endoflife.date** werden strenger geprüft, und der dort genannte Befehl zur Versionsanzeige ist als solcher gekennzeichnet.
- **Zwischenspeicher der „Passenden News“** lässt sich nicht mehr gezielt leeren.
- **Abgeschnittene komprimierte Antworten**: Eine unvollständig übertragene gzip- oder deflate-Antwort wird abgelehnt, statt als ganze Antwort zu gelten.

### Betrieb
- **Datenbank-Migration 0005**: Führt doppelte Quellen mit derselben Adresse zusammen und legt einen eindeutigen Index auf die Adresse der selbst hinzugefügten Quellen an.
- **Katalogversion 2026.10.29-4**, mit dem neuen optionalen Katalogfeld `depth` (README „Katalog pflegen“).

## 0.1.22 – Sicherheit: eigene Datenbankrolle, signierte Sicherungen, keine Ziele auf dem Docker-Host

### Fixes
- **Keine liegengebliebenen Klartext-Dateien bei den Sicherungen**: Wurde eine Sicherung oder Wiederherstellung abgebrochen, blieben Dump und Schlüssel unverschlüsselt in `data/backups/` liegen – und wurden mit den Sicherungen kopiert. Arbeitsdateien liegen jetzt daneben in `data/.backup-work/` und werden beim nächsten Lauf oder Start weggeräumt.
- **Wiederherstellung löscht nicht mehr die eigene Sicherung**: Die Sicherung vor einer Wiederherstellung konnte die älteste aufbewahrte Sicherung löschen – genau die, die gerade eingespielt wurde. Sie zählt jetzt nicht zur Aufbewahrung und bleibt 30 Tage.
- **Sicherung vor der Wiederherstellung mit derselben Passphrase**: Sie nutzt jetzt auch eine mit `--passphrase-file` angegebene Passphrase und ist damit verschlüsselt.

### Sicherheit
- **Eigene Datenbankrolle ohne Superuser-Rechte**: Die App arbeitet jetzt als `cobe_news_app`. Diese Rolle besitzt die Datenbank, kann aber keine Programme auf dem Datenbankserver starten und keine seiner Dateien lesen.
- **Sicherungen werden auf Echtheit geprüft**: Unverschlüsselte Sicherungen sind jetzt mit dem Schlüssel der Installation signiert. Eine Wiederherstellung lehnt eine veränderte Sicherung immer ab, eine unsignierte oder fremde nur mit `--allow-unsigned`.
- **Wiederherstellung nimmt nur, was Cobe News selbst anlegt**: Funktionen, Trigger, andere Schemas oder ein verändertes Schema in einer Sicherung führen zum Abbruch. Dabei wird nichts geändert.
- **Sicherungsdateien werden strenger gelesen**: Nur die erwarteten Dateien, jede einmal und in vernünftiger Größe.
- **Keine Ziele auf dem Docker-Host**: Webhooks, SMTP-Server, AD-Server und Feeds erreichen das Gateway des Containers, das Host-Netz von Docker Desktop und Namen wie `host.docker.internal` nicht mehr.
- **Kanäle ins Firmennetz nur nach Freigabe**: Benachrichtigungskanäle gehen ab Werk nur an öffentliche Adressen. Interne Ziele (z. B. n8n) gehen nur, wenn ihre Adresse oder ihr Netz in `WEBHOOK_PRIVATE_NETS` steht.
- **Weitere versteckte interne Adressen** in IPv6-Schreibweisen werden erkannt und abgelehnt.
- **Testmail und AD-Test** zeigen bei Fehlern nur noch die Art des Fehlers, keine Antworten des Servers.
- **Steuerzeichen aus Quellen und Eingaben**: Nicht darstellbare Steuerzeichen werden beim Einlesen entfernt, Anfragen mit einem Null-Zeichen werden abgelehnt. Bisher konnte ein einziger solcher Eintrag die Meldungen einer Quelle oder eines Herstellers unbemerkt blockieren.
- **Ein abgelehnter Eintrag kostet nur sich selbst**: News und Vendor News speichern jeden Eintrag für sich. Scheitert das Speichern, zeigt die Quelle den Fehler, statt gesund auszusehen.
- **Artikeltext ohne Rechenfalle**: Extrem tief verschachteltes HTML kostet keine Minuten Rechenzeit mehr. Solcher Text erscheint als einfacher Text, und das Bereinigen endet nie mitten in einem Tag.
- **Keine Werte im Fehlerprotokoll**: Scheitert eine Datenbankanweisung, stehen ihre Werte (z. B. Passwort-Hashes, E-Mail-Adressen) nicht mehr im Log.

### Betrieb
- **Vor dem Update einmal `scripts/setup-env.sh`**: Es ergänzt das Passwort `POSTGRES_APP_PASSWORD` für die neue Rolle in der `.env`. Ohne dieses Passwort startet `docker compose` nicht.
- **Neuer kurzer Dienst `db-init`**: Er läuft bei jedem Start vor der App, legt die Rolle an und überträgt ihr die Datenbank (README: PostgreSQL – Rollen, mit dem Weg zurück).
- **Neue Einstellung `WEBHOOK_PRIVATE_NETS`**: Wer Webhooks an interne Adressen schickt (z. B. n8n im LAN), trägt deren Adresse oder Netz vor dem Update in die `.env` ein (README: Benachrichtigungen → Ziele).
- **Sicherungen kopieren ohne Halbfertiges**: Der rsync-Befehl im README schließt jetzt Arbeits- und halbfertige Dateien aus.
- **Wiederherstellung auf einem neuen Server** ist im README Schritt für Schritt beschrieben.

## 0.1.21 – Wiederherstellung auch großer Datenbanken und auf einem neuen Server

### Fixes
- **Wiederherstellung großer Datenbanken**: Die Sicherung wird jetzt Stück für Stück eingespielt, statt sie ganz in den Speicher zu laden. Bisher brach die Wiederherstellung einer großen Datenbank im App-Container (512 MB) ab.
- **Wiederherstellung auf einem neuen Server**: In eine leere, frische Datenbank (App nie gestartet) lässt sich eine Sicherung jetzt direkt einspielen. Bisher brach der Befehl mit einer Fehlermeldung über eine fehlende Tabelle ab.
- **Wiederherstellung ganz oder gar nicht**: Die Zeilen je Tabelle werden noch vor dem Abschluss mit der Sicherung verglichen. Stimmen sie nicht, bleibt die Datenbank, wie sie war.
- **Vendor News: keine doppelten Benachrichtigungen nach Aus- und wieder Einschalten**: Wer einem Produkt nicht mehr folgt und es später wieder einschaltet, bekam bereits gemeldete Schwachstellen ein zweites Mal. Jetzt gilt nach dem Einschalten der aktuelle Stand als Ausgangspunkt, für alle eingetragenen Versionen.
- **Eigenes Passwort ändern verlängert die Sitzung nicht mehr**: Die Gesamtdauer einer Sitzung beginnt nach einer Passwortänderung nicht mehr von vorn.

### Sicherheit
- **Erneute Bestätigung nur mit zweitem Faktor**: Das Ändern des eigenen Passworts zählte bisher als frische Bestätigung für heikle Admin-Aktionen, ohne dass der TOTP-Code abgefragt wurde. Jetzt braucht die Bestätigung wieder den TOTP-Code.

## 0.1.20 – Katalog-Pflege: kein Fehlalarm bei veralteter CPE mit Nachfolger

### Fixes
- **Veraltete CPE mit Nachfolger**: Führt ein Produkt eine von der NVD als veraltet markierte CPE und ihren Nachfolger schon beide (z. B. 1Password), meldet die Katalog-Pflege keine Warnung mehr – die alte CPE bleibt für ältere CVEs nötig.

## 0.1.19 – Katalog-Pflege: der Vendor-News-Katalog prüft sich selbst

### Neu
- **Katalog-Pflege**: Unter *Einstellungen → Integrationen → Vendor News → Katalog-Pflege* steht, welche Katalogeinträge Pflege brauchen – mit Grund, z. B. „CPE … existiert nicht in der NVD“, „seit 40 Monaten keine CVE-Daten“ oder „endoflife.date kennt den Schlüssel nicht mehr“. Dazu Filter gefolgte/alle, letzte Prüfung, Fortschritt und „Jetzt prüfen“.
- **Automatische Prüfung**: Gefolgte Produkte werden wöchentlich geprüft, der ganze Katalog monatlich – ob jede CPE in der NVD existiert, ob es CVEs der letzten drei Jahre gibt, ob endoflife.date den Schlüssel noch kennt und wann der letzte Hinweis von Palo Alto, Fortinet oder Veeam kam.
- **Hinweis in der Schublade**: Hat ein gefolgtes Produkt ein Problem im Katalog, steht es oben in seiner Schublade, für Admins mit Link zur Katalog-Pflege.
- **Zahl an der Vendor-News-Kachel**: „2 Einträge brauchen Pflege“, wenn gefolgte Produkte betroffen sind.

### Fixes
- **Check Point Quantum / Gaia**: Eine der beiden CPEs gab es in der NVD nicht; jetzt `o:checkpoint:quantum_security_gateway_firmware` – damit erscheinen z. B. CVE-2024-24919 und weitere Lücken der Quantum-Gateways.
- **WildFly fehlte im Katalog**: endoflife.date führt WildFly nicht mehr, der Eintrag verschwand still. WildFly ist jetzt ein eigenes Produkt (Web-/App-Server) mit seiner CPE.

### Betrieb
- **Wenige, verteilte Anfragen an die NVD**: höchstens 20 pro Stunde, mit demselben Abstand und derselben Pause nach „zu viele Anfragen“ wie Vendor News, nur wenn Vendor News an ist, einem Produkt gefolgt wird und die Vendor-News-Runde gerade nicht läuft. Der ganze Katalog braucht etwa 2 300 Anfragen im Monat; der erste Durchlauf dauert rund fünf Tage. endoflife.date wird dafür nicht eigens gefragt.
- **Datenbank-Migration 0004**: zwei neue Tabellen für die Prüfergebnisse.
- **Katalogversion 2026.10.29-2**.

## 0.1.18 – Quellen-Gesundheit

### Neu
- **Quellen-Gesundheit**: Unter *Einstellungen → Integrationen → Gesundheit* steht für jede News-Quelle und jede Vendor-News-Quelle, ob sie **gesund**, **langsam**, **gestört** oder **tot** ist – mit letztem Erfolg, letztem Fehler, neuen Einträgen je Woche der letzten 4 Wochen (kleine Verlaufslinie) und mittlerer Antwortzeit. „Nur Probleme“ blendet den Rest aus; ausgeschaltete Quellen sind eingeklappt.
- **Verlauf je Quelle**: Ein Klick öffnet die Schublade mit dem Grund für den Zustand, den letzten 50 Abrufen (Zeit, Status, Dauer, Größe, neue Einträge, Fehler), den letzten Fehlern, den Zustandswechseln, der Pause bis zum nächsten Versuch und ob die Quelle bedingte Abrufe (ETag/304) kann. Bei Vendor News stehen die vielen NVD-Abfragen in einer Zeile, die Schublade listet sie einzeln.
- **Tote Quellen in der Navigation**: Ist eine Quelle tot, zeigt *Integrationen* die Anzahl in Rot.
- **Benachrichtigung „Quelle gestört oder tot“**: Neue Art für Regeln unter *Kanäle & Regeln*. Sie kommt einmal je Zustandswechsel – wenn eine Quelle gestört oder tot wird und wenn sie wieder in Ordnung ist –, nie jede Runde und auch nach einem Neustart nicht doppelt. Fällt die NVD aus, kommt eine Nachricht, nicht eine je Produkt.

### Verbessert
- **Klare Fehlerarten**: Fehler beim Abruf heißen jetzt einheitlich (Zeitüberschreitung, keine Verbindung, Zertifikat/TLS, Fehlerantwort, Serverfehler, zu viele Anfragen, abgelehnt, nicht lesbar, zu groß) – mit HTTP-Status, wo er etwas sagt.

### Betrieb
- **Abruf-Statistik in der Datenbank**: Je Abruf eine kleine Zeile (Datenbank-Migration 0003, neue Tabellen). Sie wird 60 Tage aufbewahrt und stündlich in kleinen Portionen gelöscht. Die Sicherung enthält sie, der einmalige Umzug aus SQLite (0.1.15) braucht sie nicht.
- **Nach dem Update** zeigt die Verlaufslinie zunächst „–“ für Wochen ohne Messung; sie füllt sich in den folgenden vier Wochen.

## 0.1.17 – Vendor-News-Katalog als Daten mit eigener Version

### Neu
- **Katalogversion**: Der Vendor-News-Katalog hat eine eigene Version (z. B. 2026.10.29-1), getrennt von der App. Sie steht im Reiter „Katalog“ und auf „Version & Changelog“.
- **Symbole für die Kategorien** in der Kategorieliste des Katalogs (am Desktop).

### Verbessert
- **Katalog als Daten statt Code**: Die rund 490 gepflegten Produkte liegen jetzt als YAML-Dateien, eine je Kategorie (`backend/app/catalog/`), mit Kategorien, Hinweisen und Schema daneben. Inhalt und Ergebnis sind unverändert – alle Produkte, CPEs und Hinweise sind dieselben wie in 0.1.16.
- **Katalog wird beim Start geprüft**: Schema, doppelte Schlüssel, Kategorien, CPE-Form, Versionsschemata, Herstellerquellen und deutsche und englische Texte. Ein Fehler nennt Datei und Produkt.
- **Kategorienamen und Produkthinweise kommen mit dem Katalog**, nicht mehr aus der Oberfläche – ein späterer Katalog bringt seine Texte selbst mit.

### Betrieb
- **„Katalog pflegen“ im README**: wie man ein Produkt hinzufügt, seine CPE prüft und den Katalog mit `python -m app.catalog_data` und den Tests prüft; dazu der Plan für signierte Katalog-Updates ohne neues Image (noch nicht gebaut).
- Neue Abhängigkeit PyYAML (zum Lesen der Katalogdateien).

## 0.1.16 – PostgreSQL 18 statt SQLite, Sicherung und Export

### Neu
- **Datenbank PostgreSQL 18**: Die Daten liegen jetzt in einer eigenen Datenbank (Container `cobe-news-db`, Volume `db18`) statt in der Datei `data/news.db`. Sie ist nur für die App erreichbar und hat keinen Port nach außen.
- **Umzug beim ersten Start**: Ist die neue Datenbank leer und liegt noch eine `data/news.db` von 0.1.15 da, zieht die App alles einmal um, prüft Zeilen und Inhalte und startet erst danach. Die Datei selbst bleibt unverändert – der Weg zurück zu 0.1.15.
- **Sicherung & Export in den Einstellungen** (neuer Bereich „Betrieb“): Hier stehen die letzte Sicherung mit Zeit, Größe und ob der Schlüssel enthalten ist, der Knopf „Jetzt sichern“ und die Aufbewahrung (die letzten 3–90 Sicherungen). Darunter die Liste der Sicherungen auf dem Server samt Befehlen zum Wiederherstellen.
- **Sicherung per Befehl und Zeitplan**: `python -m app.cli backup` sichert die ganze Datenbank, z. B. täglich per cron (README). Mit `BACKUP_PASSPHRASE` ist die Sicherung verschlüsselt und enthält den Schlüssel für die gespeicherten Geheimnisse.
- **Wiederherstellen mit Prüfungen**: `python -m app.cli restore` prüft Prüfsummen, Version und Schlüssel, sichert vorher den aktuellen Stand und spielt die Sicherung in einem Schritt ein – scheitert etwas, bleibt alles, wie es war.
- **Export ohne Geheimnisse** als JSON oder CSV (ZIP): Regeln, Kanäle, Quellen, gefolgte Produkte mit Versionen und Benutzer – ohne Webhook-URLs, Tokens, Passwörter oder TOTP.

### Verbessert
- **Suche schneller**: Die Suche in den News und die „Passenden News“ eines Produkts nutzen einen eigenen Index (bei 40 000 Meldungen 8 ms statt 38 ms) und finden weiter auch Wortteile wie bisher.
- **Vendor News im Hintergrund noch leichter**: Eine ruhige Runde braucht 12 ms statt 42 ms, die Prüfung auf neue Ereignisse 3 ms statt 10 ms.
- **Kein gegenseitiges Warten mehr beim Schreiben**: Viele Änderungen laufen jetzt gleichzeitig. Während Vendor News 120 000 Ereignisse schreibt, wartet eine andere Änderung höchstens 0,08 s statt 0,5 s.

### Entfernt
- **SQLite-Sonderwege**: Das schrittweise Freigeben von Speicherplatz (SQLite-VACUUM) und die Umstellungen alter Datenbanken von vor 0.1.15 gibt es nicht mehr. Wer von einer älteren Version kommt, startet zuerst einmal 0.1.15.

### Betrieb
- **Vor dem ersten Start einmal `scripts/setup-env.sh`**: Das Skript legt die `.env` an, falls sie fehlt, und erzeugt dort das Datenbank-Passwort `POSTGRES_PASSWORD`. Ohne dieses Passwort startet `docker compose` nicht.
- **Zurück zu 0.1.15**: Das Image `cobe-news:0.1.15` und die unveränderte `data/news.db` genügen (README: PostgreSQL – Umstieg und zurück). Was seit dem Umzug dazukam, fehlt dann.
- **Image mit PostgreSQL-18-Werkzeugen** (`pg_dump`, `pg_restore`, `psql`) aus dem Paketarchiv des PostgreSQL-Projekts; der Signierschlüssel ist im Dockerfile fest hinterlegt.
- **Tests laufen gegen PostgreSQL 18**: `TEST_DATABASE_URL` zeigt auf einen Server, jeder Lauf bekommt eine eigene Datenbank (README: Entwicklung / Tests).

## 0.1.15 – Vendor News: Statuszeile, Schublade in Seiten, Kanäle und Regeln sicher bearbeiten

### Neu
- **Statuszeile in „Unsere Systeme“**: Direkt unter der Zusammenfassung stehen „Handlungsbedarf · Möglicherweise · Alles aktuell · Alle“ mit Anzahl. Die Auswahl wirkt zusammen mit Suche, „aktiv ausgenutzt“ und „Support endet“, ist per Tastatur bedienbar und bleibt im Browser gemerkt.
- **„N aktuell“ in der Zusammenfassung** ist anklickbar und zeigt genau die Produkte, bei denen alles in Ordnung ist.
- **Ungenaue Versionen** (z. B. „7.4“ statt „7.4.8“) sind jetzt auch auf den Kacheln und in der Liste mit „ungenau“ markiert.

### Verbessert
- **„Alles aktuell“ nicht mehr am Ende versteckt**: Statt des grünen Streifens unter allen Kacheln erscheinen diese Produkte als kompakte grüne Kacheln – über „Alles aktuell“ auch für sich allein.
- **Schublade schneller**: Schwachstellen kommen in Seiten zu 100 („Weitere 100 anzeigen (noch 160)“); der Wechsel zwischen Schwachstellen, Versionen und News baut nichts neu auf.
- **„Auch nicht betroffene anzeigen“** lässt die Liste stehen, bis die neue da ist – kein Flackern, der Schalter behält den Fokus.
- **Fokus nach dem Schließen**: Wer die Schublade mit Escape oder „Schließen“ zumacht, landet wieder auf der Kachel, Zeile oder Schwachstelle, mit der sie geöffnet wurde.
- **CPE-Suche („Nicht im Katalog?“)**: Wenn die NVD bremst, wartet die Suche kurz und läuft dann von selbst weiter, statt einen Fehler zu zeigen; „Nichts gefunden“ wird eigens gesagt.
- **Versionen und Notizen**: Das Formular bleibt nach dem Speichern sichtbar (gesperrt), bis die Schublade den neuen Stand zeigt.
- **Zahl an „Vendor News“ in der Seitenleiste** kommt aus einer eigenen, kleinen Abfrage statt aus der kompletten Übersicht.

### Fixes
- **Keine stille Grenze mehr in der Schublade**: Bisher wurden höchstens 300 Schwachstellen gezeigt, während die Zahl 500 sagte. Jetzt lassen sich alle laden, und die Zahlen je Gruppe stimmen.
- **Folgen-Schalter sprang zurück**: Im Katalog und in der Schublade sprang der Schalter nach dem Umlegen gut eine Sekunde lang zurück. Er bleibt jetzt in der gewählten Stellung, und jede Katalogzeile hat ihren eigenen Ladezustand.
- **CPE-Suche zeigte alte Treffer**: Eine langsame Antwort zu einem früheren Suchbegriff konnte die Treffer des aktuellen überschreiben.
- **„Eigenes Produkt hinzufügen“** startet beim erneuten Öffnen leer.
- **Kanäle und Regeln gleichzeitig bearbeitet**: Hat ein anderer Admin inzwischen gespeichert, wird nichts mehr überschrieben. Die Eingaben bleiben stehen, ein Hinweis erklärt es, und „Aktuellen Stand laden“ holt den gespeicherten Stand. Auch der Regel-Schalter in der Liste speichert nicht mehr über eine fremde Änderung hinweg.
- **Listenansicht**: Die Zahlen unter „betroffen“, „kritisch“ und „ausgenutzt“ stehen rechtsbündig unter ihren Überschriften, „Support bis“ linksbündig wie seine Überschrift.
- **Benutzerliste auf dem Handy**: Der Chip „Temporäres Passwort“ (oder „Notfallkonto“) überlappt nicht mehr „Lokal“ – die Zeile bricht sauber um.
- **Veeam-Versionen finden**: Für Veeam Agent for Linux steht jetzt `veeamconfig version` bzw. die Paketversion von `veeam` oder `veeam-nosnap`; bei Veeam Backup & Replication der Hinweis, den Build nicht aus der Systemsteuerung abzulesen (sie zeigt nach Updates teils den alten).

## 0.1.14 – Vendor News: richtige Urteile, keine doppelten Meldungen, deutlich schneller

### Neu
- **„Jetzt aktiv ausgenutzt“**: Wird eine Schwachstelle, die schon gemeldet wurde, später aktiv ausgenutzt (neu im KEV), kommt einmal eine eigene Benachrichtigung „Jetzt aktiv ausgenutzt: …“ – bei Ransomware mit Hinweis.
- **Weitere Veeam-Produkte im Katalog**: Veeam Backup for Microsoft Azure, Veeam Backup for Google Cloud und Veeam Management Pack for System Center.

### Verbessert
- **Benachrichtigungen mit lesbarem Titel**: Meldungen zu Schwachstellen nennen denselben kurzen Titel wie die Seite (z. B. „Command Injection in the GlobalProtect feature“) statt des langen NVD-Textes.
- **Vendor News im Hintergrund fast ohne Last**: Die Runde jede Minute sieht nur noch Produkte an, bei denen sich etwas geändert hat. Mit vielen Daten (30 Produkte, 60 000 NVD-Einträge, 40 000 Meldungen) braucht eine ruhige Runde 0,04 s statt 1,4 s, und die App bleibt dabei bedienbar (Verzögerung anderer Anfragen unter 1 ms statt 0,7 s).
- **Übersicht „Unsere Systeme“ schneller**: nach neuen Daten 11 s statt 82 s, sonst 7 ms statt 91 ms; die Schublade eines Produkts mit vielen Lücken 5 ms statt 356 ms.
- **Neu ankommende Daten** berechnen nur das betroffene Produkt neu, nicht alle; gleichzeitige Aufrufe warten auf dieselbe Berechnung.
- **Weniger Speicher**: höchstens rund 470 MB statt rund 1,2 GB (Spitze); wichtig bei der Speichergrenze des Containers.
- **Einem Produkt folgen** geht schneller (0,6 s statt 2 s) und hält die anderen Anfragen nicht mehr auf.
- **News-Liste**: Die Hinweise „betrifft deine Systeme“ werden außerhalb der Hauptschleife berechnet und gemerkt (10 ms statt 67 ms je Seite); „Passende News“ in der Schublade kommen aus einem Zwischenspeicher.
- **Alte Ereignisse aufgeräumt**: Ereignisse entfernter Versionen und nicht mehr gefolgter Produkte werden gelöscht – die Tabelle wächst nicht mehr mit jeder Änderung.
- **NVD sagt „zu viel“ (429)**: Dann pausieren alle NVD-Abfragen gemeinsam – die übrigen Produkte der Runde, die Details der News und die CPE-Suche fragen erst nach der Pause wieder, statt weiter abgelehnt zu werden.
- **Ungenaue Versionen**: Wer z. B. „7.4“ statt „7.4.8“ einträgt, sieht unter dem Feld einen gelben Hinweis mit Beispiel; die Karte der Version zeigt „ungenau“. Speichern geht weiterhin.
- **„Genaue Version angeben“** statt „Update verfügbar“, wenn sich mit einer ungenauen Version nicht sagen lässt, ob schon die neueste installiert ist (bei Veeam weiter „Build angeben“).

### Fixes
- **Doppelte Benachrichtigung**: Meldete erst die NVD eine Lücke und später der Hersteller dieselbe CVE, kam eine zweite Benachrichtigung. Jetzt bleibt es bei einer pro Produkt, Version und CVE.
- **Falsches „nicht betroffen“ bei kurzen Versionen**: „7.4“ bei FortiOS oder „1.25“ bei nginx galt als 7.4.0 bzw. 1.25.0 – eine Lücke in 7.4.5 bis 7.4.8 erschien als „nicht betroffen“. Jetzt heißt es „möglicherweise betroffen – Version zu ungenau“, wo sich die Releases unterscheiden.
- **Folgen-Schalter löschte Notiz und Tags**: Aus- und wieder Einschalten im Katalog leerte Notiz und Tags. Jetzt bleiben sie erhalten.
- **Auswahllisten in Schubladen**: Escape in einer geöffneten Auswahlliste schloss die ganze Schublade und ließ die Seite bis zum Neuladen unbedienbar. Jetzt schließt Escape nur die Liste, und die Liste ist wieder per Tastatur bedienbar.
- **Tooltip in der Produkt-Schublade**: Escape auf einem Fachbegriff (z. B. CPE) schließt nur den Tooltip, nicht mehr die Schublade.
- **Lücken beim NVD-Abruf**: Hatte die NVD seit dem letzten Abruf mehr als 2000 Einträge einer CPE geändert, gingen Einträge verloren. Jetzt kommen alle Seiten.
- **Von der NVD zurückgezogene CVEs** verschwinden; einmal pro Woche werden je CPE die neuesten Einträge neu geholt, und was die NVD für das Produkt nicht mehr listet, verliert die Zuordnung.
- **Eigene Produkte (per CPE)** bekamen CVEs nicht, die zuerst über die Details einer News gespeichert wurden.
- **Katalog aktualisieren** funktioniert auch bei ausgeschaltetem Vendor News; bekommt ein gefolgtes Produkt durch die Aktualisierung neue CPEs, werden die schon gespeicherten CVEs zugeordnet.
- **Eine Quelle, die immer ablehnt** (z. B. HTTP 403), hält die Benachrichtigungen der anderen Quellen eines Produkts nicht mehr auf.
- **Reihenfolge der Schwachstellen**: Bei gleichem Status und CVSS stehen jetzt die neuesten oben.
- **Versionsangaben**: „1:2.3“ (Debian-Epoch) wird nicht mehr als 1.2.3 gelesen, „7.0(3)I7(9)“ bei Cisco nicht mehr falsch verglichen; GitLab-Versionen mit „-ee“/„-ce“ werden einheitlich angenommen.
- **Veeam-Katalog**: Veeam ONE nutzt die CPEs, die es in der NVD wirklich gibt (a:veeam:one, a:veeam:one_reporter); Veeam Agent for Linux hat keine CPE in der NVD und wird über die Veeam-KB und den Namen erkannt; Veeam Backup & Replication bekommt zusätzlich a:veeam:backup_and_replication.
- **Fehlende Texte**: „laut Hinweis alle Versionen betroffen“ und Fehlermeldungen der CPE-Suche erscheinen als Text statt als interner Schlüssel.

### Betrieb
- Beim ersten Start werden die Vendor-News-Ereignisse einmal um ihre Produkt-Version ergänzt (Spalte `scope`); danach holt jede CPE einmal die neuesten NVD-Einträge neu.

## 0.1.13 – Vendor News: Übersicht „Unsere Systeme“ neu gestaltet

### Neu
- **Zielversion auf jeder Karte**: „Update auf 4.14.6 behebt alle 31 Lücken“ – die kleinste Version eurer Release-Linie, die die meisten Lücken schließt; sonst „behebt 18 von 21 – für 3 gibt es noch keinen Fix“, „Neuere Linie nötig: …“ oder bei Cloud-Diensten „Vom Hersteller behoben“.
- Bei mehreren eingetragenen Versionen mit unterschiedlichem Ziel steht eine Zeile je Version.
- **Zusammenfassung oben**: Produkte mit Handlungsbedarf, aktiv ausgenutzt, nächstes Support-Ende – jeder Teil filtert die Übersicht.
- **Listenansicht**: Kacheln oder sortierbare Liste (Produkt, Versionen, Zielversion, betroffen, kritisch, ausgenutzt, Support bis); der Browser merkt sich die Wahl.
- **Hinweis bei gleichen Daten**: Produkte, die die NVD nicht unterscheidet (z. B. Wazuh Agent und Wazuh Manager), sagen das auf der Karte.

### Verbessert
- **Übersicht nach Dringlichkeit**: aktiv ausgenutzt vor kritisch vor betroffen vor möglicherweise; Produkte ohne Befund stehen kompakt am Ende („Alles aktuell: …“).
- **Farben mit Bedeutung**: Rot nur noch bei aktiv ausgenutzten oder kritischen Lücken, Bernstein bei betroffen, neutral bei nur „möglicherweise“ – nicht mehr jede betroffene Karte ist rot.
- **Lesbare Titel**: Schwachstellen zeigen den Titel des Herstellers oder eine kurze Beschreibung statt des Werbesatzes aus der NVD; ohne beides die Art der Lücke („SQL Injection“) mit der betroffenen Komponente.
- **Karten aufgeräumt**: Support-Stand je Version („Support endet bald“, „Kein Support mehr“) auf der Karte, die drei wichtigsten Schwachstellen mit CVSS, kein wiederholtes „betrifft euch“.

### Fixes
- **Uralte CVEs nicht mehr „möglicherweise“**: Einträge mit unklaren Daten, die mindestens ein Jahr vor eurer Release-Linie erschienen sind (z. B. CVE-2009-3631 bei TYPO3 13.4.37), stehen gefaltet als „Unklare Altdaten“ und zählen nicht mehr mit – weder in Zahlen noch in Benachrichtigungen. Aktiv ausgenutzte bleiben immer sichtbar.
- **Rote Zahl in der Seitenleiste** nur noch, wenn eine aktiv ausgenutzte Lücke eine eurer Versionen wirklich betrifft.

## 0.1.12 – Changelog neu gegliedert

### Verbessert
- Der Changelog ist neu gegliedert: Jede Version listet ihre Änderungen unter „Neu“, „Verbessert“, „Fixes“, „Sicherheit“, „Entfernt“ und „Betrieb“ – kurz, eine Änderung pro Punkt.
- Die Seite „Version & Changelog“ zeigt diese Gruppen mit farbigen Kennzeichen; eingeklappte ältere Versionen nennen die Zahl je Gruppe (z. B. „9 verbessert · 5 Fixes“), auch auf dem Handy.

## 0.1.11 – Veeam in Vendor News

### Neu
- **Veeam in Vendor News**: Der Security-KB-Feed von Veeam ist jetzt eine Hersteller-Quelle wie Palo Alto und Fortinet.
- Je KB-Artikel kommen alle CVEs (aus Titel und Text), CVSS, der Link und das Datum.
- Je CVE und Produkt stehen die betroffenen Builds je Release-Linie („13.1.1.18 and all earlier version 13.1 builds“) und die Builds mit dem Fix („13.1.2 (build 13.1.2.57)“).
- Hinweise zu anderen Linien werden mitgelesen: „Older versions are not affected“, „Version 13 is not affected“, „nicht getestet, als betroffen zu betrachten“.
- Gilt für Veeam Backup & Replication (mit Enterprise Manager), Veeam ONE, Backup for Microsoft 365, Service Provider Console, Recovery Orchestrator, Kasten und die Agents.
- Das Urteil von Veeam entscheidet vor der NVD – für alle CVEs des Artikels.
- Die laufenden Listen „List of Security Fixes and Improvements“ sind keine Sicherheitshinweise und werden übergangen.
- **Veeam Agent for Linux** ist ein eigenes Produkt, denn Windows- und Linux-Agent haben eigene Build-Nummern.
- **Details aus der Quelle für Veeam-Meldungen**: Meldungen der Quelle „Veeam Security“ zeigen „Betroffene Versionen“ je Produkt mit Fix-Build, CVSS, CVEs und „Betrifft deine Systeme“ – gelesen aus der Meldung selbst, ohne zusätzliche Anfrage.

### Verbessert
- **Veeam-Versionen**: Am besten den ganzen Build eintragen (z. B. 12.3.2.4934, auch „13.1.2 (build 13.1.2.57)“). Das Formular „Neue Version eintragen“ sagt, wo er steht: Konsole → Help → About, Control Panel des Agents, Paketversion unter Linux, Helm bei Kasten.
- Mit einer kurzen Angabe wie 12.3.2 entscheidet Cobe News nur, was für jeden Build von 12.3.2 gilt. Sonst steht „möglicherweise betroffen – ohne Build-Nummer nicht entscheidbar“ und statt „Aktuell“ der Hinweis „Build angeben“ – nie ein falsches „nicht betroffen“.
- Eine Angabe wie „12.3.2 P4“ lässt sich nicht vergleichen und wird abgelehnt.
- „Veeam Agent for Windows / Linux“ heißt jetzt „Veeam Agent for Microsoft Windows“. Wer bisher einen Linux-Agent eingetragen hat, folgt bitte dem neuen Eintrag „Veeam Agent for Linux“.
- Das Datum („Stand“) einer Veeam-Meldung erscheint als Tag statt als „01:00 MEZ“.

### Fixes
- **News auf dem Handy**: Eine lange Zeile „betrifft deine Systeme: …“ machte eine Kachel breiter als den Bildschirm, sodass die Liste bei 375 px seitlich scrollte. Jetzt wird die Zeile gekürzt.

### Betrieb
- Veeam wird nur abgerufen, wenn einem Veeam-Produkt gefolgt wird: eine Anfrage je Runde (alle 6 Stunden, als bedingte Anfrage mit ETag/Last-Modified, sobald Veeam sie sendet), höchstens eine pro Minute an www.veeam.com.

## 0.1.10 – E-Mail-Server unter „Kanäle“, Benachrichtigungen robuster und schneller

### Verbessert
- **E-Mail-Server unter „Kanäle“**: Oben in „Einstellungen → Kanäle & Regeln → Kanäle“ steht „E-Mail-Server: Server:Port · eingerichtet / nicht eingerichtet“ mit „Bearbeiten“ – eine Schublade mit allen SMTP-Einstellungen und der Testmail.
- Ein neuer E-Mail-Kanal ohne Server fragt in seiner Schublade zuerst nach dem Server; er gilt für alle E-Mail-Kanäle.
- E-Mail-Kanäle ohne Server zeigen „E-Mail-Server fehlt“, sonst ihren letzten Fehler.
- Speichern des E-Mail-Servers startet die E-Mail-Kanäle neu – ohne Pause und ohne alten Fehler.
- Alte Links (/settings/mail, /settings/smtp) führen zur neuen Stelle; die API bleibt gleich.
- **Schnellere Benachrichtigungsrunde**: Sie sah bisher jede Minute alle Regeln durch – bei großen Datenbanken bis zu einer Sekunde, auch ohne etwas zu verschicken. Jetzt nur noch, wenn eine Meldung oder ein Vendor-News-Ereignis eingetroffen ist, sich Kanäle, Regeln oder der E-Mail-Server geändert haben oder ein neuer Versuch fällig ist – dazu alle 10 Minuten ein voller Durchgang, etwa für eine inzwischen höher eingestufte Meldung.
- **Webhook – gleiche Nachricht, gleiche ID**: `X-Cobe-Delivery` bzw. `id` war bei jedem Versuch neu. Jetzt behält dieselbe Nachricht bei einem neuen Versuch nach einem Fehler ihre ID, und der Empfänger kann Doppelte verwerfen. Zugestellt wird „mindestens einmal“ (siehe README).
- **Kanal-Status**: Ein erfolgreicher „Testen“ löscht den alten Fehler und beendet die Pause.
- „Nächster Versuch“ erscheint bei einem Kanal nur noch, wenn er in der Zukunft liegt.

### Fixes
- **Löschen während des Versands**: Wurde eine Meldung (Aufbewahrung) oder ein Kanal gelöscht, während eine Benachrichtigungsrunde lief, wurde die ganze Runde zurückgenommen – alle Kanäle bekamen dieselben Nachrichten noch einmal. Jetzt wird jede Nachricht direkt nach dem Versand als verschickt vermerkt, jeder Kanal für sich; was inzwischen fehlt, wird einfach nicht vermerkt.
- Ein Fehler bei einem Kanal ändert nichts mehr bei den anderen Kanälen derselben Runde.
- **Erweiterte Regel schickte Altes**: Bekam eine Regel weitere Schweregrade, Quellen oder Arten (z. B. „Hoch“ zusätzlich zu „Kritisch“), schickte sie alles, was seit ihrem Anlegen eingetroffen war und erst jetzt passte. Jetzt gilt Neues ab der Änderung; was schon vorher passte und noch offen war, kommt weiterhin.
- **Gleichzeitige Änderungen**: Speicherten zwei Admins gleichzeitig den E-Mail-Server oder die Einstellungen von News bzw. Vendor News, überschrieb der Zweite still den Ersten. Jetzt erscheint „Inzwischen von jemand anderem geändert“.
- Eine Regel, deren Kanal gerade gelöscht wurde, sowie eine gleichzeitig gelöschte Regel oder ein gelöschter Kanal führen zu derselben Meldung statt zu einem Serverfehler.

### Entfernt
- Die eigene Seite „E-Mail-Versand“ – der E-Mail-Server steht jetzt unter „Kanäle“.

## 0.1.9 – News-Liste, Test-Benachrichtigung mit Rückmeldung, „Support endet bald“ einheitlich

### Neu
- **Test-Benachrichtigung mit Rückmeldung**: Der Test sagt jetzt, was passiert ist – „Test zugestellt – Chrome hat die Meldung an das System übergeben“, „Der Browser hat die Anzeige verweigert: …“ oder nach 20 Sekunden, dass der Push nicht ankam, mit dem Push-Dienst, den der Server erreichen muss.
- Bei „zugestellt“ steht dabei, wo man Mitteilungen im System erlaubt – macOS: Systemeinstellungen → Mitteilungen → Google Chrome erlauben; Windows: Einstellungen → System → Benachrichtigungen; jeweils Fokus bzw. „Nicht stören“ aus.
- Der Hintergrunddienst des Browsers (Service Worker) meldet dafür an die Seite zurück, ob er die Benachrichtigung anzeigen konnte; im offenen Tab zählt die Rückmeldung des Browsers, ob sie angezeigt wurde oder scheiterte.
- Die Karte zeigt außerdem die Berechtigung und ob dieser Browser ein Push-Abo hat und bei welchem Push-Dienst.
- **News-Liste lädt beim Scrollen nach**: Die nächste Seite kommt automatisch, sobald das Ende der Liste in Sicht ist; „Weitere laden“ bleibt als Knopf.

### Verbessert
- **„Support endet bald“ einheitlich unter 6 Monaten**: Karte und Benachrichtigung warnten erst unter 90 Tagen, die Schublade schon unter 6 Monaten. Jetzt gilt überall dieselbe Schwelle von 183 Tagen, und ein Test hält alle Stellen gleich.
- Release-Linien mit 3–6 Monaten Restlaufzeit melden sich dadurch einmalig neu („EOL naht“).
- Karten außerhalb des Bildschirms zeichnet der Browser nicht – auch tausende Meldungen bleiben flüssig.
- Schlägt das Laden einer Seite fehl, steht der Fehler am Listenende mit „Erneut versuchen“, statt dass die App es endlos wieder probiert.
- Markieren lädt nicht mehr bei jedem Klick die ganze Liste neu.
- **Suchen ohne Flackern**: Eine neue Suche oder ein anderer Filter zeigt die bisherigen Meldungen abgeblendet weiter, bis die neuen da sind – kein „Lädt …“ mehr bei jedem Tastendruck.
- **Uhrzeiten mit Zeitzone**: In der Meldungs-Schublade steht die Zone dabei (MEZ/MESZ, englisch CET/CEST) – die doppelte Stunde bei der Zeitumstellung ist eindeutig.

### Fixes
- **„Alle als gelesen“ passend zur Suche**: Direkt nach dem Tippen konnte der Knopf noch die Treffer der vorigen Suche markieren. Er wartet jetzt, bis die Suche angewendet ist.
- **Markieren nach einem Fehler**: Schlug „gelesen/ungelesen“ fehl, kamen auch zwischenzeitlich markierte Meldungen zurück, und nachgeladene Seiten verschwanden. Jetzt kommt nur diese eine Meldung an ihren Platz zurück, nie doppelt.
- **Link auf eine gelöschte Meldung**: Statt eines endlos drehenden Ladekreises heißt es „Meldung nicht mehr vorhanden“, und der Link wird aus der Adresse entfernt.
- **„Gestern“ heißt gestern**: Relative Angaben zählen Kalendertage in deiner Zeitzone statt 24-Stunden-Blöcken – Montag 23 Uhr ist am Mittwoch 1 Uhr „vorgestern“.
- **Schubladen auf dem Handy**: Die Knöpfe unten in der News-Schublade wurden bei 375 px abgeschnitten. Sie brechen jetzt um, ebenso in der Vendor-Schublade.
- Die Karte „Keine bekannte Schwachstelle betrifft eure Versionen“ macht die Seite auf dem Handy nicht mehr breiter.

## 0.1.8 – News-Logik: Einstufung, Zusammenführen, Rückstand, neue Quellen

### Neu
- **Neue Quellen, ab Werk an**: CERT.at Warnungen, CERT@VDE (OT-Hersteller), SecurityWeek ICS/OT und Veeam Security.
- **Neue Quellen zum Einschalten**: Canadian Centre for Cyber Security, CERT-FR Alertes (Französisch), watchTowr Labs, Huntress, Rockwell Automation, Oracle Security Alerts, Risky Bulletin und Microsoft Patchday (MSRC).
- Microsoft Patchday bringt eine Meldung je Patchday-Release aus Microsofts Verzeichnis der Releases (CVRF-Index), mit Link zu den Release Notes.
- Neue Quellen erscheinen nach dem Update mit ihrem Standard; was ein Admin geschaltet hat, bleibt so.

### Verbessert
- **Geänderte Meldungen**: Ändert eine Quelle eine Meldung („[UPDATE] … wird aktiv ausgenutzt“), werden Titel und Text übernommen, die Schwere steigt (sinkt aber nie), und die CVEs werden ergänzt.
- **„Auch bei …“ zählt mit**: Eine Meldung, die mehrere Quellen bringen, erscheint jetzt im Quellenfilter jeder dieser Quellen, in deren Regeln und Desktop-Auswahl und in der Anzahl je Quelle – und bleibt sichtbar, solange eine davon eingeschaltet ist.
- **Kurze Pause bei Verbindungsfehlern**: Timeouts und Verbindungsfehler (DNS, TLS, Proxy) ließen eine Quelle bis zu 16 Stunden pausieren; jetzt höchstens eine Stunde oder ein Abrufintervall, wenn es länger ist.
- Eine Zeitüberschreitung beim Lesen heißt jetzt „Keine Antwort in 30 Sekunden“ statt „Keine Verbindung“.
- **CISA Alerts ab Werk aus**: www.cisa.gov lehnt automatische Abrufe aus vielen Netzen ab (403). Cobe News umgeht das nicht (keine Browser-Kennung, keine falschen Header) und zeigt jetzt „Die Quelle lehnt automatische Abrufe ab (403). Cobe News umgeht das nicht – Quelle ausschalten oder später erneut versuchen.“ Neue Installationen haben die Quelle aus; der CISA-KEV-Katalog bleibt an.
- Cobe News merkt sich jetzt jedes Schalten einer Quelle – wer CISA Alerts einschaltet, behält sie.
- Meldungen ohne eigenes Datum bleiben bei der Aufbewahrung, solange ihr Feed sie noch listet.
- Ein kürzeres Abrufintervall einer Quelle gilt sofort.
- Eine wieder eingeschaltete Quelle startet ohne alten Fehler und ohne alte Pause.
- **Schneller**: Die Zähler der News-Liste brauchen bei 50 000 Meldungen 27 statt 66 ms.

### Fixes
- **„Aktiv ausgenutzt“ trotz Verneinung**: Meldungen mit „nicht aktiv ausgenutzt“, „has not been exploited in the wild“, „no known exploit in the wild“, „keine aktive Ausnutzung“ oder „Kein Zero-Day“ wurden als kritisch eingestuft. Jetzt zählt eine Verneinung direkt davor.
- Ebenso fälschlich kritisch waren die Zero-Day-Initiative (auch mit Bindestrich), ein „Out-of-Band-Management-Interface“ und Malware, die „in the wild“ gesichtet wurde. „In the wild“ bzw. „in freier Wildbahn“ zählt jetzt nur, wenn es um eine Ausnutzung geht.
- Auch der Exploit-Status in CSAF-Advisories erkennt jetzt „nicht“ und „kein“.
- **CVSS-Werte**: „CVSS-Score von 9.8“ und „CVSS-Basiswert 9,8“ werden jetzt gelesen. „CVSS:3.1/AV:N…“ oder „CVSS 3.1“ gelten nicht mehr als Wert 3.1.
- **Datumsangaben**: Feeds mit deutschen Wochentagen und Monaten („Di, 27 Okt 2026“) und mit Zonen wie MEZ, MESZ oder CEST bekommen die richtige Uhrzeit, statt als UTC gelesen zu werden oder ganz ohne Datum zu bleiben. „CST“ bleibt wie im Standard (RFC 822) US-Zentralzeit.
- CVE-Nummern mit typografischen Bindestrichen (z. B. aus Word) werden erkannt.
- **Benachrichtigungen bei CISA KEV und ENISA EUVD**: Einträge mit reinem Datum (ohne Uhrzeit) galten als „Mitternacht UTC“ und wurden schon wenige Stunden nach dem Abruf als Rückstand behandelt – nie an Regeln, Desktop oder Web Push gemeldet. Jetzt zählt so ein Datum bis zum Ende des Tages.
- Ob eine Meldung Rückstand ist, wird einmal beim Speichern entschieden und gilt für Regeln, Desktop-Benachrichtigungen und Web Push gleich. Meldungen ohne eigenes Datum sind nur im ersten Abruf einer Quelle Rückstand; was vor dem Update zurückgehalten wurde, bleibt zurückgehalten.
- **Gleicher Titel, andere Meldung**: Eine Quelle, die denselben Titel ein paar Tage später unter neuer Adresse bringt (CISA „Adds Two Known Exploited Vulnerabilities …“, CERT-Bund „[hoch] Linux Kernel …“), verlor die zweite Meldung. Jetzt werden Titel nur noch über Quellen hinweg zusammengeführt.
- Titel in kyrillischer oder chinesischer Schrift fallen nicht mehr zu einer Meldung zusammen.
- Ein „Retry-After“ mit einem Datum in der Vergangenheit führt nicht mehr zu einer negativen Pause.
- Nach dem Erhöhen der Aufbewahrung kommen bereits gelöschte Meldungen nicht mehr als ungelesen zurück.
- „Nächster Versuch“ erscheint bei einer Quelle nur noch, wenn er in der Zukunft liegt.
- Eine eingebaute Quelle mit neuer Adresse vergisst ETag, Pause und Fehler der alten.
- Zweimal gleichzeitig dieselbe Adresse hinzufügen ergibt eine Quelle und einen Hinweis statt eines Fehlers 500.
- **Quelle löschen räumt auf**: Meldungen, die auch andere Quellen bringen, bleiben – die nächste Quelle übernimmt sie. Regeln und Desktop-Auswahl nennen die gelöschte Quelle nicht mehr; nannten sie nur diese, sendet die Regel keine News mehr bzw. die Desktop-Benachrichtigung wird ausgeschaltet, statt plötzlich für „alle Quellen“ zu gelten.

### Sicherheit
- Ein Feed mit einem präparierten Titel (Hunderttausende „<“) konnte die Verarbeitung minutenlang blockieren. Titel und Versionsangaben aus Advisories werden jetzt vor der Auswertung gekürzt.

### Betrieb
- Bestehende Installationen, in denen CISA Alerts nie jemand geschaltet hat, schalten die Quelle beim Update einmal aus. Bis 0.1.6 wurde nicht festgehalten, ob ein Admin eine Quelle geschaltet hat – wer sie bewusst angelassen hat, schaltet sie wieder ein.
- Die neuen ausgehenden Hosts der neuen Quellen stehen in der README.
- Gelöschte Meldungen geben ihren Speicherplatz in kleinen Schritten frei. Dafür wird die Datenbank beim ersten Start einmal umgestellt (bei 50 000 Meldungen etwa eine Sekunde).

## 0.1.7 – Sicherheit: Web Push, Downloads, Anmeldung und Verzeichniskonten

### Fixes
- **Kein Schwall nach dem Wiedereinschalten**: Wird ein deaktiviertes Konto wieder aktiviert, kommen per Push nur noch Meldungen, die danach eintreffen – nicht alles aus der Zwischenzeit.
- Nach dem Abmelden bekommt dieser Browser keine Pushes mehr; eine nur abgelaufene Sitzung beendet Push nicht (siehe README).
- **Push-Schlüssel (VAPID)**: Ließ sich der gespeicherte Schlüssel nicht mehr lesen (`SECRET_KEY` geändert, Eintrag beschädigt), scheiterte Push dauerhaft. Jetzt entsteht ein neuer Schlüssel, die alten Abos werden gelöscht, und die Browser melden sich mit dem neuen an.
- **Gleichzeitige Änderungen**: Speicherten zwei Admins dasselbe Konto oder dieselben Anmelde-Einstellungen (AD, Entra, Sitzungen), überschrieb der Zweite still den Ersten. Jetzt erscheint „Inzwischen von jemand anderem geändert“.
- Gleichzeitiges Anlegen desselben Namens gibt eine klare Meldung statt eines Serverfehlers.
- **AD-Sperren**: Gesperrte AD-Konten waren in der Benutzerliste nicht zu sehen und ließen sich nicht entsperren. Jetzt sieht und löst ein Admin sie.
- Abgelehnte AD-Anmeldungen sperrten ein gleichnamiges lokales Konto. Sperren zählen jetzt je Herkunft getrennt.
- Ein gesperrtes AD-Konto wird gar nicht erst am Domänencontroller geprüft.
- **Umbenennungen im Verzeichnis**: Wurde ein AD- oder Entra-Konto umbenannt, blieb der alte Name. Jetzt folgt der Name dem Konto.
- Der Name eines im Verzeichnis gelöschten Kontos wird für ein neues Konto frei.
- **Einrichtung**: Brach die Ersteinrichtung auf halbem Weg ab, war sie als erledigt markiert, aber ohne Admin – und ließ sich nicht wiederholen. Jetzt gilt alles oder nichts; ein solcher Zustand bekommt beim nächsten Start ein neues Setup-Token.
- **Sitzungsdauer**: Ein kürzeres absolutes Timeout galt nur für neue Sitzungen, jetzt sofort für alle.
- Zwei Datenbank-Sicherungen in derselben Sekunde verhindern den Start nicht mehr.
- Der Zertifikatswächter versucht ein gescheitertes Neuladen von nginx in der nächsten Runde erneut.
- Eine Datenbank der allerersten Version lässt sich jetzt aktualisieren.

### Sicherheit
- **Downloads mit fester Obergrenze, auch komprimiert**: Ein Feed, Logo, Katalog (KEV, EUVD, endoflife.date), CSAF- oder NVD-Abruf oder die Antwort eines Webhooks bzw. von Telegram konnte als gzip-„Bombe“ aus wenigen KB im Speicher Hunderte MB werden. Jetzt entpackt Cobe News selbst, mit Obergrenze; angenommen wird nur unkomprimiert oder eine Schicht gzip/deflate (`Accept-Encoding: gzip, deflate`).
- **Web Push lässt sich nicht mehr lahmlegen**: Ein Browser, dessen Push-Dienst langsam antwortet oder dauernd Fehler liefert, hielt die Runde für alle auf. Jetzt hat jeder Browser je Runde 30 Sekunden, die ganze Runde 2 Minuten, und mehr Browser werden gleichzeitig beliefert.
- Ein Push-Abo, das 12-mal in Folge scheitert, wird gelöscht; der Browser meldet sich beim nächsten Besuch neu an.
- Push-Ziele bleiben auf die Push-Dienste der Browserhersteller beschränkt, höchstens 10 Browser je Person.
- **Docker Desktop: keine Sperre für alle**: Unter Docker Desktop kommen alle Anfragen von derselben Gateway-Adresse – ein Spraying-Versuch konnte damit alle aussperren. Das Gateway, der Proxy selbst und Adressen aus `SHARED_ADDRESSES` werden nie geblockt, Fehlversuche darüber nur gebremst; die Kontosperren gelten weiter.
- `X-Forwarded-For` gilt weiterhin nur vom mitgelieferten nginx bzw. von Adressen aus `TRUSTED_PROXIES`.
- **SMTP-Server**: Als SMTP-Server ließen sich interne Ziele eintragen (Loopback, Cloud-Metadaten, eigene Docker-Netze). Jetzt gilt dieselbe Regel wie beim Webhook: Firmennetz ja, interne Ziele nein. Der Name wird einmal aufgelöst und genau diese Adresse verbunden.
- **Notfall-Admin gebremst**: Das nie gesperrte Notfallkonto ließ sich von vielen Adressen gleichzeitig raten. Nach 20 Fehlversuchen pro Stunde wartet jede Prüfung 3 Sekunden, und es läuft nur eine gleichzeitig – der Besitzer kommt weiter hinein.
- **Erneut bestätigen**: Anmelde-Einstellungen, Rollen-Zuordnungen, Admins anlegen, Rollen ändern, Passwort/TOTP anderer zurücksetzen und Konten löschen verlangen eine Bestätigung der letzten 10 Minuten – Passwort und TOTP-Code (AD-Konten: AD-Passwort und Code), Entra-Konten bei Microsoft. Ein Dialog fragt danach und führt die Änderung dann aus.
- **AD-Konto zum Admin befördert**: Eine ältere Reader-Sitzung arbeitete nach der Beförderung als Admin weiter – ohne TOTP. Jetzt enden bei jeder Rollenänderung alle älteren Sitzungen des Kontos.
- **Cookies**: Auch das CSRF-Cookie heißt mit HTTPS `__Host-cobe_news_csrf` und lässt sich so von keiner Subdomain und keiner http-Seite setzen.

### Betrieb
- Neuer Befehl `python -m app.cli rotate-vapid`: erneuert den Push-Schlüssel mit Absicht, ohne Neustart.
- Die README erklärt, was man unter Docker Desktop bei den Anmeldesperren sieht und was zu tun ist.
- Ein SMTP-Relay auf dem Docker-Host oder einer anderen internen Adresse erlaubt `SMTP_ALLOW_INTERNAL` in der `.env`.
- Skripte, die die nun bestätigungspflichtigen Aufrufe nutzen, bestätigen vorher über `/api/auth/reauth`.

## 0.1.6 – Katalog: neue Kategorien und 169 Produkte

### Neu
- **Neue Kategorien** (Sicherheitsthemen stehen zusammen): Load Balancer & Reverse Proxy, DNS, DHCP & IPAM, Container & Kubernetes, Backup & Wiederherstellung, Mail & Mail-Security, ITSM & Ticketing, Monitoring & Observability, SIEM & Logging, Schwachstellen-Scanner, Identität & Zugriff (IAM/SSO), PKI & Zertifikate, OT/ICS (Industrie).
- **169 neue Produkte**, je mit in der NVD geprüften CPE-Kennungen (ohne CPE: Suche über Namen, CNA-Daten und News), Cloud-Dienste als „Cloud-Dienst“, mit Suchwörtern, Beispielversion, Aliasen und – wo es das gibt – Release-Linien von endoflife.date.
- **Neu in Firewalls & VPN**: Arista NG Firewall (Untangle); Check Point Remote Access VPN Client; Check Point Security Management / Smart-1; Clavister NetShield / cOS; Endian Firewall; Forcepoint NGFW; genua genucenter; genua genugate; Hillstone Networks (StoneOS); Huawei USG / HiSecEngine; IPFire; Juniper Secure Connect; Kerio Control; LANCOM R&S Unified Firewalls (LCOS FX); Securepoint UTM (NextGen Firewall); Securepoint VPN Client; Sophos Connect (VPN-Client); Sophos UTM (SG); Sophos ZTNA; WatchGuard Mobile VPN with SSL / IKEv2.
- **Neu in Switches, Router & WLAN**: Allied Telesis AlliedWare Plus; Arista CloudVision (CVP, CVaaS); Arista EOS; Cisco Business / Small Business Switches (CBS, SG); Cisco Catalyst Center (DNA Center); D-Link Business Switches (DGS, DXS); Dell SmartFabric OS10 (PowerSwitch); ExtremeCloud IQ (Cloud); H3C Comware; HPE Aruba AOS-S (ArubaOS-Switch, ProVision); HPE Aruba EdgeConnect SD-WAN (Silver Peak); HPE Aruba Instant On; HPE Aruba Networking Central (Cloud); HPE OfficeConnect Switches; Huawei VRP (Switches, Router); LANCOM Switches (LCOS SX); MikroTik SwOS; NETGEAR Managed Switches (ProSAFE, Insight); NVIDIA Cumulus Linux / Onyx (Mellanox); RUCKUS ICX (FastIron); RUCKUS SmartZone / Unleashed; TP-Link Omada (Controller, Switches); Ubiquiti EdgeRouter (EdgeOS); Ubiquiti UISP / airMAX (airOS); Ubiquiti UniFi Access; Ubiquiti UniFi Access Points (Firmware); Ubiquiti UniFi Protect; Ubiquiti UniFi Switch (USW, Firmware); Ubiquiti UniFi Talk; VyOS; Zyxel Switches (Nebula).
- **Neu in Load Balancer & Reverse Proxy**: Progress Kemp LoadMaster.
- **Neu in DNS, DHCP & IPAM**: Infoblox NIOS; ISC Kea DHCP; Unbound; Windows DNS Server.
- **Neu in Virtualisierung & Hypervisor**: Azure Local (Azure Stack HCI); KVM (Linux kernel); libvirt; Microsoft Hyper-V Server 2019 (standalone); Nutanix AHV; OpenStack (Nova, Neutron, Keystone …); Parallels Desktop; Parallels RAS; QEMU; Red Hat OpenShift Virtualization (KubeVirt); Red Hat Virtualization; SUSE Harvester (HCI); System Center Virtual Machine Manager (SCVMM); VMware vSAN; VMware vSphere Replication; Windows Admin Center; Xen Orchestra; Xen Project Hypervisor.
- **Neu in Container & Kubernetes**: Helm; K3s; Portainer.
- **Neu in Backup & Wiederherstellung**: Acronis Cyber Protect (Agent, Management Server); Arcserve UDP; Bacula / Bareos; Barracuda Backup; Cohesity DataProtect; Datto (SIRIS, ALTO, BCDR); Dell Avamar; Dell NetWorker; Dell PowerProtect Data Manager; Dell PowerProtect DD (Data Domain OS); Druva (inSync, Phoenix) (Cloud); Hornetsecurity VM Backup (Altaro); HYCU; IBM Storage Protect (Spectrum Protect, TSM); NAKIVO Backup & Replication; Redstor Backup (Cloud); Rubrik (Security Cloud, CDM); SEP sesam; Synology Active Backup for Business; Veeam Agent for Windows / Linux; Veeam Kasten (K10); Veeam Recovery Orchestrator; Veeam Service Provider Console; Veritas Backup Exec.
- **Neu in Mail & Mail-Security**: Hornetsecurity 365 Total Protection (Cloud); Mimecast Email Security (Cloud); NoSpamProxy; Proofpoint Email Protection (Cloud); Rspamd; SEPPmail Secure E-Mail Gateway; Trend Micro Email Security (Cloud).
- **Neu in ITSM & Ticketing**: GLPI; ServiceNow (Cloud); TOPdesk; Zammad; Znuny / OTRS.
- **Neu in Monitoring & Observability**: Datadog Agent; Nagios Core; Uptime Kuma.
- **Neu in Security & Endpoint**: Check Point Harmony Endpoint; FortiEDR.
- **Neu in SIEM & Logging**: Elastic Agent & Fleet Server (Elastic Security); Exabeam (New-Scale SIEM, Advanced Analytics); Fluentd; IBM QRadar SIEM; LogRhythm SIEM; Microsoft Sentinel (Cloud); Microsoft Sysmon; OpenText ArcSight (ESM, Logger); Rapid7 Insight Agent; Rapid7 InsightIDR (Cloud); Security Onion; Securonix Unified Defense SIEM (Cloud); Splunk SOAR; Splunk Universal Forwarder; Sumo Logic (Cloud); Trend Vision One (platform) (Cloud); Wazuh Agent; Wazuh Manager (Server).
- **Neu in Schwachstellen-Scanner**: Greenbone / OpenVAS; Qualys Cloud Agent; Tenable Nessus; Tenable Nessus Agent.
- **Neu in Identität & Zugriff (IAM/SSO)**: Active Directory Federation Services (AD FS); Cisco Duo (Authentication Proxy, Windows Logon); FortiAuthenticator; FreeIPA; Okta (Workforce Identity) (Cloud); Okta Verify (App); PingFederate; privacyIDEA; WatchGuard AuthPoint.
- **Neu in PKI & Zertifikate**: Active Directory Certificate Services (AD CS); Keyfactor EJBCA.
- **Neu in OT/ICS (Industrie)**: Beckhoff TwinCAT; Belden Hirschmann (HiOS, Classic); CODESYS Control (Runtime); Moxa (NPort, EDS, MXview); Phoenix Contact PLCnext; Rockwell ControlLogix / GuardLogix (Firmware); Rockwell FactoryTalk (View, Linx, AssetCentre); Schneider Electric EcoStruxure (Control Expert, Machine Expert); Schneider Electric Modicon (M340, M580); Siemens SCALANCE (Switches, Router, WLAN); Siemens SIMATIC S7-1200 (CPU-Firmware); Siemens SIMATIC S7-1500 (CPU-Firmware); Siemens SIMATIC WinCC; Siemens SINEC NMS; Siemens TIA Portal; WAGO PFC100 / PFC200.
- **Neu in Cloud-Dienste**: Securepoint Unified Security Cloud (Cloud); Sophos Central (Cloud).
- **Hyper-V-Hinweis**: Die Build-Nummer des Hosts angeben (z. B. 10.0.20348.2762 bei Server 2022), nicht die Integrationsdienste oder eine KB; gezeigt werden CVEs, die Hyper-V nennen.
- Neue Hinweise auch für Windows-Rollen (AD FS, AD CS, Windows-DNS), OT-Firmware und Cisco Meraki.

### Verbessert
- **Aufgeteilt**: „Storage & Backup“ in Storage & NAS und Backup & Wiederherstellung.
- **Aufgeteilt**: „Virtualisierung & Container“ in Virtualisierung & Hypervisor (inkl. VDI) und Container & Kubernetes.
- **Umsortiert nach Switches, Router & WLAN**: Cisco Meraki (MS, MR, MX) aus Cloud-Dienste.
- **Umsortiert nach Load Balancer & Reverse Proxy**: F5 BIG-IP und NetScaler ADC (Citrix ADC) aus Firewalls & VPN; FortiADC aus Switches, Router & WLAN; Envoy aus Weitere Server-Software; HAProxy, Traefik und nginx / NGINX Plus aus Web-/App-Server & Laufzeiten.
- **Umsortiert nach DNS, DHCP & IPAM**: BIND 9 und ISC DHCP aus Weitere Server-Software.
- **Umsortiert nach Virtualisierung & Hypervisor**: oVirt aus Weitere Server-Software.
- **Umsortiert nach Container & Kubernetes**: Argo CD, Argo Workflows und Istio aus Weitere Server-Software; Contour, DaoCloud Enterprise, Docker Engine, ExternalDNS, HAProxy Ingress, Harbor, Karpenter, Kubernetes, Kubernetes CSI Node Driver Registrar, Kubernetes Node Feature Discovery, Kyverno, MetalLB, Podman, Rancher, Red Hat OpenShift und containerd aus Virtualisierung & Hypervisor.
- **Umsortiert nach Backup & Wiederherstellung**: Commvault, HPE Zerto, NetBackup Appliance OS, Proxmox Backup Server, Veeam Backup & Replication, Veeam Backup for Microsoft 365, Veeam ONE und Veritas NetBackup aus Storage & NAS.
- **Umsortiert nach Mail & Mail-Security**: Roundcube Webmail und Zimbra Collaboration aus Collaboration & DevOps; Dovecot, Exim, Pigeonhole und Postfix aus Weitere Server-Software; Cisco Secure Email Gateway (ESA) und FortiMail aus Security & Endpoint; Proxmox Mail Gateway aus Virtualisierung & Hypervisor.
- **Umsortiert nach ITSM & Ticketing**: Atlassian Jira Service Management aus Collaboration & DevOps; ManageEngine ServiceDesk Plus und SolarWinds Web Help Desk aus Fernzugriff & IT-Management.
- **Umsortiert nach Monitoring & Observability**: Grafana, Icinga Web und Prometheus aus Weitere Server-Software; Checkmk, Icinga, Nagios XI, Paessler PRTG Network Monitor, SolarWinds Platform (Orion) und Zabbix aus Fernzugriff & IT-Management.
- **Umsortiert nach SIEM & Logging**: Cortex XSIAM aus Cloud-Dienste; Elasticsearch und OpenSearch aus Datenbanken; Elastic Beats, Fluent Bit, Grafana Loki, Graylog, Kibana, Logstash und Splunk Enterprise aus Weitere Server-Software; Cortex XSOAR und FortiSIEM aus Security & Endpoint.
- **Umsortiert nach Identität & Zugriff (IAM/SSO)**: Microsoft Entra Connect / Cloud Sync aus Microsoft-Server; authentik aus Weitere Server-Software; ManageEngine ADSelfService Plus aus Fernzugriff & IT-Management; Keycloak aus Security & Endpoint.
- **Besser auffindbar**: Hyper-V auch als „HyperV“/„Hyper V“, Sophos Firewall als „XG“, „XGS“, „SFOS“, Aruba-Switches als „ProCurve“/„ProVision“, UniFi als „UniFi Switch“/„Ubiquiti“, Proxmox VE als „PVE“.
- Stormshield heißt jetzt „Stormshield Network Security (SNS)“.
- LANCOM-Switches (LCOS SX) sind ein eigenes Produkt.
- **Katalog jetzt 828 Produkte** (vorher 659).
- **Produkte je Kategorie**: Firewalls & VPN 45, Switches, Router & WLAN 54, Load Balancer & Reverse Proxy 8, DNS, DHCP & IPAM 6, Betriebssysteme 54, Virtualisierung & Hypervisor 38, Container & Kubernetes 22, Storage & NAS 7, Backup & Wiederherstellung 32, Microsoft-Server 7, Mail & Mail-Security 16, Collaboration & DevOps 13, ITSM & Ticketing 8, ERP & Business 15, Web-/App-Server & Laufzeiten 53, Datenbanken 38, Monitoring & Observability 12, Security & Endpoint 25, SIEM & Logging 30, Schwachstellen-Scanner 4, Identität & Zugriff (IAM/SSO) 13, PKI & Zertifikate 2, Passwortmanager & Zugangsverwaltung 31, OT/ICS (Industrie) 16, Fernzugriff & IT-Management 12, Browser & Client-Software 58, Geräte & Firmware 23, Cloud-Dienste 19, Frameworks & Entwicklung 68, Weitere Server-Software 99.
- Automatische Prüfungen für den Katalog: eindeutige Schlüssel, gültige Kategorien und CPE-Formate, Beschriftung jeder Kategorie und jedes Hinweises auf Deutsch und Englisch, gleiche Reihenfolge der Kategorien in Server und Oberfläche, Suche nach den Aliasen.
- Geprüft, noch nicht eingebaut: Veeam veröffentlicht einen eigenen Sicherheits-Feed (Atom, je Hinweis Produkt, CVEs, betroffene und behobene Builds) – eine mögliche Hersteller-Quelle für genaue Versionsvergleiche.

### Fixes
- **Kategorie-Liste im Katalog**: Lange Namen („Passwortmanager & Zugangsverwaltung“, „Web-/App-Server & Laufzeiten“) liefen in ihre Zahl und über die Spalte hinaus in die Produktliste. Jetzt bricht der Name auf höchstens zwei Zeilen um (darüber gekürzt, voller Name als Tooltip).
- Die Zahl steht rechts in eigener Spalte mit gleich breiten Ziffern; der gefolgte Teil („1 /“) wie bisher in der Primärfarbe. Geprüft für alle Kategorien, Deutsch und Englisch, Desktop und 375 px, hell und dunkel.

## 0.1.5 – Schublade sofort da: keine Datenbank-Sperre mehr durch Hintergrundabrufe

### Verbessert
- **Schubladen**: Titel und Hersteller bzw. Quelle stehen sofort da (aus der Karte), darunter Platzhalter, bis die Details geladen sind.
- Bei einem Serverfehler versucht die Schublade es einmal nach 1 s erneut; ohne Antwort nach 10 s erscheint der Fehler mit „Erneut versuchen“ – kein minutenlanges stilles Wiederholen mehr.
- **Gemessen** (Wegwerf-Instanz, Vendor-News- und Details-Runde mit 3 s langsamen Hersteller-Antworten, 4 parallele Anfragen): vorher p50 7 ms, p95 10 380 ms, max 10 459 ms, 12 × HTTP 500; nachher p50 11 ms, p95 19 ms, max 59 ms, keine Fehler.

### Fixes
- **Schublade brauchte fast eine Minute**: Ein Klick auf eine Karte in Vendor News (oder auf eine Story) zeigte lange nichts, manchmal „database is locked“ (HTTP 500). Die Hintergrundrunden („Details aus der Quelle“, Vendor-News-Abrufe von NVD, Palo Alto, Fortinet, KEV, endoflife.date, Web Push) sperrten die Datenbank, während sie auf langsame Hersteller-Server und die NVD-Pausen (6,5 s) warteten. Jede Anfrage, die schreiben musste – schon das Vermerken „zuletzt aktiv“ der Sitzung –, wartete bis zu 10 s und brach dann ab; die Oberfläche versuchte es still erneut.
- Jetzt wird vor jedem Abruf gespeichert und die Sperre freigegeben; das Ergebnis wird danach in einem kurzen Schritt geschrieben.
- Große NVD-Abgleiche werden in Paketen zu 500 Einträgen geschrieben; das Zuordnen zu den Produkten läuft vorher und außerhalb der Sperre.
- Neu bewertete Ereignisse, der Web-Push-Stand, Logos und das Aufräumen alter Stories (in Paketen) halten die Datenbank ebenfalls nur kurz.
- **Sitzung**: „Zuletzt aktiv“ wird höchstens alle 5 Minuten (bzw. jedes Fünftel der Leerlaufzeit) gespeichert und wartet höchstens 1 s; ist die Datenbank gerade belegt, wird es übersprungen – eine Anfrage scheitert nie daran.

### Betrieb
- **SQLite**: Write-Ahead-Log mit `synchronous=NORMAL`, überall dieselbe Wartezeit von 10 s.
- **Wächter im Log**: Eine Schreib-Sperre, die länger als 2 s offen ist, erscheint als Warnung „slow write transaction“ mit der Stelle im Code, die sie begonnen hat.

## 0.1.4 – Versionen übersichtlich, PAN-OS-Befunde korrigiert, Passwortmanager

### Neu
- **Neue Kategorie „Passwortmanager & Zugangsverwaltung“** im Katalog: Passwork, Bitwarden (Server und Clients), Bitwarden Secrets Manager, Vaultwarden, 1Password, KeePass (aus „Clients“ verschoben), KeePassXC, LastPass, Keeper, Dashlane, Proton Pass, NordPass, Psono, Passbolt, Passwordstate, Netwrix Password Secure, Devolutions Server und Remote Desktop Manager, Delinea Secret Server, CyberArk PAM und Privilege Cloud, ManageEngine Password Manager Pro und PAM360, Pleasant Password Server, TeamPass, Enpass, RoboForm, Zoho Vault; HashiCorp Vault und FortiPAM ebenfalls dort.
- **Formular „Neue Version eintragen“**: mit Beschriftungen, „z. B.“-Platzhaltern, Formatprüfung beim Tippen und dem Befehl, der die Version zeigt (zum Kopieren).
- Ohne eingetragene Version erklärt ein Hinweis, warum sie sich lohnt.
- Tooltip „Was ist eine Release-Linie?“.

### Verbessert
- **Reiter „Versionen“ neu geordnet**: eingetragene Versionen als Karten (Version groß, Bezeichnung, Anzahl Geräte).
- Klare Status-Chips je Version: „1 betrifft diese Version“ (führt zu den Schwachstellen), „Aktuell“ oder „Update verfügbar → 11.2.16“, „Support bis 02.05.2027“ (gelb unter 6 Monaten, rot „Kein Support mehr seit …“), „Neuere Linie“ als Hinweis mit Erklärung.
- Bearbeiten per Stift, Entfernen mit Rückfrage.
- **Release-Linien erklärt**: Spalten mit Erklärung, Status „Unterstützt / Support endet bald / Kein Support“, „eure Linie“ markiert, Linien ohne Support eingeklappt, Daten als 02.05.2027, Quelle endoflife.date.
- Notiz und Tags stehen zuletzt und werden ebenfalls erst per Stift bearbeitet.
- **Schwachstellen gruppiert**: „Betrifft eure Versionen“ und „Möglicherweise betroffen – Daten nicht eindeutig“ getrennt, je mit Erklärung; der Grund steht bei jeder Version.
- Die Kurzliste der Karte zeigt den Status jedes Eintrags („betrifft euch“ / „möglicherweise“) in der Reihenfolge der Schublade; ein Klick öffnet die Schublade bei genau diesem Befund.

### Fixes
- **Falsches „möglicherweise betroffen“ bei PAN-OS**: Ein Palo-Alto-Hinweis zu zwei CVEs (PHP, CVE-2026-109618 und CVE-2026-109619) kannte nur die erste; die zweite wurde allein nach NVD-Daten bewertet. Jetzt gehören alle CVEs aus Kennung, Titel und Text zum Hinweis, und das Urteil des Herstellers entscheidet (11.2.4-h23: nicht betroffen, 11.2.4-h20: betroffen).
- Gespeicherte Hersteller-Hinweise werden beim Start einmal korrigiert.
- Ein NVD-Eintrag „pan-os:-“ (Produkt ohne Version) zählt nicht mehr als „alle Versionen betroffen“.
- Palo-Alto-Linien mit einer einzelnen betroffenen Version („11.2.2“, Fix „>= 11.2.3“) werden verglichen statt als „nicht vergleichbar“ gemeldet.
- **Tooltip öffnete sich von selbst**: Beim Öffnen einer Schublade (Vendor News, News) oder eines Dialogs bekam das erste Element den Fokus – z. B. der Begriff „CPE“, dessen Erklärung dann aufsprang. Jetzt bekommt die Schublade selbst den Fokus; Tab führt weiter, Escape schließt.
- **Neuer Katalog erst nach dem nächsten Abgleich**: Ein aktualisierter Katalog im Datenordner, der mit älteren kuratierten Einträgen gebaut wurde, verdeckte nach einem Update die neuen. Der Katalog merkt sich jetzt, mit welchem Stand er gebaut wurde, und bekommt beim Laden den aktuellen.

### Betrieb
- Bedienregeln für künftige Masken als eigenes Dokument (docs/UX.md, verlinkt im README).

## 0.1.3 – Version & Changelog

### Neu
- **Seite „Version & Changelog“** (Benutzermenü in der Seitenleiste → „Version & Changelog“): die laufende Version, darunter „Neu in“ dieser Version, ältere Versionen zum Aufklappen.

### Betrieb
- Die Texte kommen aus dieser Datei, die jetzt mit im Image liegt – Version und Notizen passen immer zusammen.

## 0.1.2 – Details aus der Quelle

### Neu
- **Details aus der Quelle**: Zu jeder Meldung das strukturierte Advisory dahinter. In der Schublade „Betroffene Versionen“ (je Produkt Bereich und Fix-Version), CVSS, CVEs zum Kopieren, „Remote angreifbar“, „Workaround/Mitigation vorhanden“, „Stand: Update vom …“ und woher die Details kommen.
- Auf der Kachel stehen CVSS und z. B. „betrifft GitLab <19.5.1“.
- **Quellen der Details**: BSI CERT-Bund (WID) als CSAF 2.0, Siemens ProductCERT CSAF, Cisco CSAF, Fortinet CSAF, Palo Alto (CVE-5-JSON); CISA KEV und ENISA EUVD aus der Meldung; sonst die NVD zu den CVEs (gekennzeichnet „aus NVD“, mit Rate-Limit).
- **Verknüpft mit Vendor News**: „Betrifft deine Systeme“ mit den betroffenen Versionseinträgen; BSI-, Siemens- und Cisco-Advisories werden Befunde der gefolgten Produkte – samt Benachrichtigung.
- Einstellungen → News: Schalter „Details aus der Quelle“ (ab Werk an).

### Verbessert
- Ändert sich der Titel einer Meldung („[UPDATE]“), werden ihre Details sofort neu geholt, und der Titel folgt jetzt auch.

### Betrieb
- Je Advisory eine Anfrage; Details frischer Meldungen werden täglich neu geholt.

## 0.1.1 – Vendor News

### Neu
- **Seitenpunkt „Vendor News“**: Katalog mit rund 630 Produkten (aus endoflife.date gebaut, kuratiert ergänzt um Palo Alto, Fortinet, Cisco, Check Point, Ivanti, NetScaler, SAP, Microsoft-Server u. v. m.), mit Suche, Kategorien und Schalter „Folgen“.
- Eigene Produkte per CPE.
- Mehrere Versionen pro Produkt (mit Bezeichnung und Anzahl), direkt in der Zeile bearbeitet; das Versionsformat wird je Hersteller geprüft.
- **Schwachstellen genau für die eingetragenen Versionen**: aus Palo-Alto-Advisory-JSON, Fortinet-CSAF und der NVD (CPE-Bereiche und CNA-Daten); CISA KEV und ENISA EUVD für „aktiv ausgenutzt“.
- Versionsvergleich je Schema (PAN-OS-Hotfixes, FortiOS, Cisco, Windows-Builds, VMware, Ivanti, allgemein). Nie fälschlich „nicht betroffen“ – sonst „möglicherweise betroffen“.
- Release-Linien, aktuellste Version und Support-/EOL-Daten von endoflife.date; Update- und EOL-Hinweise.
- Passende News je Produkt (gleiche CVE oder Produktname).
- **Neue Regel-Arten**: „Schwachstelle betrifft eines unserer Systeme“ und „Neue Version / EOL naht“ über die bestehenden Kanäle – einmal pro Produkt und Version, ohne Rückstand.
- **Einstellungen → Integrationen → Vendor News**: an/aus, Intervalle, NVD-API-Schlüssel (verschlüsselt gespeichert), „Jetzt abrufen“, „Katalog aktualisieren“ und der Zustand jeder Abfrage.

## 0.1.0 – erste Version

### Neu
- **News**: RSS-/Atom-Feeds von Presse, Behörden/CERTs, Herstellern und Research, dazu die JSON-Kataloge CISA KEV und ENISA EUVD.
- Schwere-Regeln, eine Meldung je URL, Titel oder CVE, Neu/Gelesen pro Person, Suche und Filter.
- **Anmeldung**: lokale Konten mit TOTP, Active Directory (LDAP), Entra ID (OIDC), Rollen admin/reader, Gruppen-Zuordnung, Notfall-Admin.
- **HTTPS** über den mitgelieferten nginx: selbstsigniert (automatisch erneuert), eigenes Zertifikat oder eigener Proxy davor.
- **Kanäle & Regeln**: E-Mail, Teams, Slack, Discord, Telegram, eigener Webhook (HMAC); jede Meldung einmal pro Kanal.
- **Desktop-Benachrichtigungen** im Hintergrund-Tab und **Web Push** bei geschlossenem Tab.
- Eigenes **Logo**, Anmeldeseite und Oberfläche (Seitenleiste, Einstellungen, Einrichtungsassistent).

### Sicherheit
- Schutz gegen Raten von Passwörtern und Password Spraying.
- Abruf der Feeds mit Schutz vor Zugriffen ins interne Netz (SSRF), Größen- und Zeitlimits.

### Betrieb
- Abruf mit bedingten Anfragen und Pausen.
