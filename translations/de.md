# German: style and vocabulary

Rules for `de.po`. Read them before you change a German text, and add a word
here when you had to decide on one.

## Style

- Address the reader as **Sie**, and only where a sentence needs it.
- Buttons, menu entries and keyboard hints use the infinitive, noun first:
  "Server hinzufügen", "Log verfolgen", "Speichern".
- Notices are short statements: "Server gestartet.", "Schlüssel gespeichert."
- Failures: "… fehlgeschlagen: {error}" or "… konnte nicht … werden."
- Work in progress: "Server werden geladen…". The ellipsis follows without a
  space.
- Write plain German. Split a long English sentence into two if it helps.
- Quotation marks are „…“. The dash between clauses is " – ".
- Keep the punctuation at the end: a sentence with a full stop keeps it, a label
  without one stays without.
- Compounds with an English or product name take hyphens: SSH-Schlüssel,
  API-Token, AWS-Konto, Bitwarden-Eintrag, OVH-Projekt.
- Keep it short. Buttons, column titles and short labels have little room:
  stay close to the English length, and abbreviate a short label if needed
  ("Verb.", "Konf.").

## Values

- `{name}`, `${name}` and every tag, bracket and backslash stay exactly as they
  are. They may move to another place in the sentence.
- Never attach an ending to a value. Put a noun in front of it where German
  needs a case: "Server {server} wird gestoppt."
- Key names stay as the app shows them: Ctrl+S, Shift+F6, Enter, Esc.
- `{key}` is a key on the keyboard: "Mit {key} hinzufügen", "{key} drücken, um …".

## Vocabulary

| English | German |
|---|---|
| access (to a vault) | Zugang |
| account | Konto |
| acknowledge | quittieren |
| action | Aktion |
| added by hand, hand-added entry | manuell hinzugefügt, manueller Eintrag |
| AI | KI (but "Servonaut AI" is a name) |
| annotation | Notiz |
| approve | genehmigen |
| audit log | Audit-Log |
| backup (settings, Memory) / backup (Hetzner's product) | Sicherung / Backup |
| ban / unban (IP) | sperren / entsperren, page: "IP-Sperren" |
| billing, billed | Abrechnung, abgerechnet ("berechnet" reads as calculated) |
| bind, binding (a key to a server) | zuordnen, Zuordnung |
| block, blocked (a connector) | sperren, gesperrt |
| break-glass key | Notfallschlüssel |
| bucket | Bucket |
| certificate | Zertifikat |
| check against a list (a connector) | abgleichen |
| command | Befehl |
| compromised, reported compromised | kompromittiert, als kompromittiert gemeldet |
| computer, machine / device | Computer / Gerät |
| chat panel | Chat-Bereich |
| Config sync | Konfig-Sync |
| confirm | bestätigen |
| connect, connection | verbinden, Verbindung |
| connector | Konnektor, Konnektoren |
| console | Konsole |
| credentials | Zugangsdaten |
| custom server | eigener Server |
| delete / remove | löschen / entfernen |
| deletion protection | Löschschutz |
| demo mode | Demomodus |
| details | Details |
| developer copy (of a connector) | Entwicklerkopie |
| discard / dismiss | verwerfen / ausblenden |
| drift | Drift, Abweichung |
| dry run | Probelauf |
| entry, item (vault) | Eintrag |
| envelope (Memory Sync) | Datenpaket |
| exposure (of a key) | Gefährdung |
| failed | fehlgeschlagen |
| file / folder / path | Datei / Ordner / Pfad |
| filter | Filter, filtern |
| finding (in Memory) | Erkenntnis |
| finding (scan, monitoring, audit) | Befund |
| fingerprint | Fingerabdruck |
| firewall | Firewall |
| fleet | Flotte |
| floating IP | Floating IP |
| follow log | Log verfolgen |
| grant (access to a vault) | Freigabe |
| hand over (to a new computer) | übergeben |
| guard level | Schutzstufe |
| host key | Host-Schlüssel |
| hosted summary | gehostete Zusammenfassung |
| image | Image |
| inspect | ansehen |
| instance | Instanz |
| inventory | Bestand |
| issue (a certificate) | ausstellen |
| key (SSH, API, vault) | Schlüssel |
| key (keyboard) | Taste |
| key file | Schlüsseldatei |
| key pair | Schlüsselpaar |
| keychain, keyring | Schlüsselbund |
| keyword scan | Stichwort-Scan |
| launch (a server, an instance) | erstellen ("starten" is power on) |
| load balancer | Load Balancer |
| location / region | Standort / Region |
| lock / unlock (vault) | sperren / entsperren |
| log, log group | Log, Log-Gruppe |
| marketplace | Marktplatz |
| member / owner / admin | Mitglied / Inhaber / Admin |
| named secret | benanntes Geheimnis |
| Memory (saved facts about a server) | Memory: "Memory öffnen", "Server-Memory", "Flotten-Memory" |
| memory (RAM) | RAM |
| network, network zone | Netzwerk, Netzwerkzone |
| operation | Vorgang |
| outcome | Ergebnis |
| passphrase / password | Passphrase / Passwort |
| pending | ausstehend |
| permission | Berechtigung |
| pin, pinned (a host key) | anheften, angeheftet |
| placement group | Placement-Gruppe |
| plan (subscription) | Tarif |
| power off / shut down | ausschalten / herunterfahren |
| primary IP | Primary IP |
| printed key, the sheet | ausgedruckter Schlüssel, Ausdruck |
| private / public (IP, key) | privat / öffentlich |
| proactive monitoring | proaktive Überwachung |
| probe (a server for Memory) | erfassen, Erfassung |
| project | Projekt |
| provider | Anbieter |
| publisher (of a connector) | Herausgeber |
| reboot | neu starten |
| rebuild / reinstall | neu aufsetzen / neu installieren |
| recovery key: any / of the identity (SVRK1-) / of a vault (SVTR1-, SVTR2-) | Wiederherstellungsschlüssel / Identitäts-Wiederherstellungsschlüssel / Tresor-Wiederherstellungsschlüssel; never shorten one kind to another |
| refresh | aktualisieren |
| registry (Servonaut's list of connectors) | Servonaut-Registry |
| relay | Relay |
| remediation | Behebung |
| rename | umbenennen |
| reset (a Google Cloud server) | zurücksetzen |
| resize | Größe ändern |
| resolve, resolved (a finding, an exposure) | erledigen, erledigt |
| restore | wiederherstellen |
| reverse DNS | Reverse DNS |
| review | prüfen |
| reviewed (a connector) | geprüft |
| revoke | widerrufen |
| role | Rolle |
| rotate (a key) | erneuern |
| rule | Regel |
| safety number | Sicherheitsnummer |
| scan | Scan, scannen |
| secret | Geheimnis |
| security group | Sicherheitsgruppe |
| select, choose, pick | auswählen |
| server type | Servertyp |
| service account | Dienstkonto |
| settings | Einstellungen |
| set up, setup | einrichten, Einrichtung |
| share / shared (with a team) | freigeben / freigegeben |
| sign in / sign out, a login | anmelden / abmelden, Anmeldung |
| signing key | Signaturschlüssel |
| snapshot | Snapshot |
| speech model | the one that reads replies aloud: Sprachausgabemodell; the one for dictation: Spracherkennungsmodell |
| start / stop | starten / stoppen |
| start over (with an empty vault) | neu beginnen, Neubeginn |
| state, status | Status |
| storage box | Storage Box |
| summary | Zusammenfassung |
| sync | Sync, synchronisieren |
| tag / label (cloud) | Tag / Label |
| team | Team |
| terminate (EC2) | löschen ("terminieren" means to schedule) |
| terminal | Terminal |
| theme | Farbschema |
| threshold | Schwellenwert |
| token | Token |
| tool (of the AI) | Tool |
| unavailable | nicht verfügbar |
| update | aktualisieren, Update |
| upgrade (plan) | Upgrade |
| upgrade (a vault to stronger encryption) | umstellen, Umstellung ("stärkere Verschlüsselung") |
| vault | Tresor ("Servonaut-Tresor", "Team-Tresor", "Tresorschlüssel") |
| verified provider (mark of a connector) | Anbieter geprüft (always name the provider: the connector itself was not reviewed; 17 characters at most) |
| verify | überprüfen |
| voice input / voice output | Spracheingabe / Sprachausgabe |
| volume | Volume |
| whole number | ganze Zahl |
| zone | Zone |

These stay as they are: Servonaut, Servonaut AI, Memory Sync, Bitwarden, AWS,
EC2, WAF, CloudTrail, CloudWatch, OVH, OVHcloud, Hetzner, Hetzner Cloud, Robot,
Google Cloud, Compute Engine, gcloud, Azure, SSH, SCP, SFTP, MCP, API, CLI,
DNS, CPU, RAM, IP, ID, URL, JSON, Docker, Ollama, and OVH's "Application Key",
"Application Secret" and "Consumer Key".

## Same word, same place

| English | German |
|---|---|
| Add | Hinzufügen |
| Apply | Übernehmen |
| Back | Zurück |
| Cancel | Abbrechen |
| Clear | Leeren |
| Close | Schließen |
| Continue | Weiter |
| Copy | Kopieren |
| Create | Erstellen |
| Default | Standard |
| Description | Beschreibung |
| Edit | Bearbeiten |
| Files | Dateien |
| Help | Hilfe |
| Hidden | Verborgen |
| Loading… | Wird geladen… |
| Name | Name |
| Next / Previous | Weiter / Zurück (pages: Nächste / Vorherige) |
| None | Keine |
| Off / On | Aus / Ein |
| Open | Öffnen |
| Quit | Beenden |
| Retry | Erneut versuchen |
| running / stopped | läuft / gestoppt |
| Save | Speichern |
| Search | Suchen |
| Select all / Select none | Alle auswählen / Auswahl aufheben |
| Share | Freigeben |
| Type | Typ |
| Unknown | Unbekannt |
| Upgrade | Upgrade |
| Username | Benutzername |
| Yes / No | Ja / Nein |
