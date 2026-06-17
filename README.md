# Secure University E-Voting Prototype

Progetto per il corso di **Algoritmi e Protocolli per la Sicurezza**.

Il progetto implementa un prototipo semplificato di sistema di votazione elettronica remota per un’elezione universitaria a scelta singola tra tre candidati.

L’obiettivo è mostrare l’utilizzo di meccanismi crittografici e protocollari per supportare autenticazione, autorizzazione al voto, segretezza della scheda, revoting, verificabilità individuale, verificabilità universale e scrutinio finale.

## Architettura del prototipo

Nel modello concettuale il sistema distingue diverse funzioni logiche:

* Registration
* Authentication
* Election Server
* Bulletin Board
* Logging
* Tallying
* Audit

Nel prototipo alcune componenti sono accorpate per ridurre la complessità implementativa:

* **Authentication & Registration Server**: verifica le credenziali dello studente, controlla l’idoneità al voto e rilascia un token firmato revotable.
* **Election Server**: riceve le schede cifrate, verifica i token, gestisce il revoting, genera receipt, mantiene la Bulletin Board e il logging integrato.
* **Tallying Server**: riceve le sole schede finali valide, le decifra, calcola il risultato e lo firma digitalmente.
* **Audit Module**: verifica la coerenza tra Bulletin Board, log, schede valide e risultato finale firmato.

## Funzionalità principali

Il prototipo supporta:

* autenticazione dello studente tramite credenziali simulate;
* verifica dell’idoneità tramite lista locale di studenti autorizzati;
* test negativo per studente presente ma non idoneo al voto;
* emissione di token firmati revotable;
* cifratura ibrida della scheda di voto;
* invio del voto cifrato all’Election Server;
* revoting con regola dell’ultimo voto valido;
* generazione di receipt crittografiche;
* Bulletin Board pubblica logicamente append-only;
* scrutinio dei voti finali validi;
* firma digitale del risultato finale;
* audit finale tramite modulo dedicato;
* test di manipolazione per verificare che l’audit rilevi incoerenze;
* test di replay attack per verificare che lo stesso messaggio di voto non possa essere riutilizzato.

## Meccanismi crittografici utilizzati

Il progetto utilizza:

* **RSA-PSS** per le firme digitali dei token, del `TallyInput` e del risultato finale;
* **RSA-OAEP** per cifrare la chiave simmetrica temporanea;
* **AES-GCM** per cifrare la scheda elettorale;
* **SHA-256** per generare hash e receipt;
* **timestamp e nonce** per mitigare replay attack;
* **passphrase** per proteggere le chiavi private salvate nei file PEM;
* **PKI simulata** tramite chiavi pubbliche distribuite localmente;
* **TLS assunto** nel modello teorico per proteggere i canali di comunicazione.

Nel prototipo, la PKI viene simulata tramite una cartella locale `keys/`, contenente le chiavi pubbliche e private dei componenti principali. In un sistema reale, le chiavi pubbliche sarebbero distribuite tramite certificati digitali firmati da una Certification Authority, mentre le chiavi private resterebbero custodite separatamente da ciascun server. Questa scelta è una semplificazione implementativa del prototipo locale.

# Analisi prestazionale e misurazioni quantitative

Il progetto include due moduli aggiuntivi per l’analisi delle prestazioni e dell’overhead del protocollo:

* costoopcrittografiche.py

Questo script esegue benchmark quantitativi delle principali operazioni crittografiche del sistema, al fine di valutare l’impatto computazionale delle scelte progettuali.

Le metriche misurate includono:

* generazione chiavi RSA-2048;
* firma digitale RSA-PSS dei token;
* cifratura ibrida AES-GCM + RSA-OAEP lato client;
* verifica della firma e controllo di freschezza lato Election Server;
* decifratura ibrida e scrutinio lato Tallying Server.

I risultati sono espressi in millisecondi medi per operazione e permettono di stimare la scalabilità del sistema in scenari di carico elevato.

Lo script simula inoltre componenti realistici del protocollo (token JSON, nonce, timestamp, ciphertext) per rendere le misurazioni coerenti con il flusso reale del sistema.

* measurejson.py

Questo modulo fornisce una utility per la misurazione dell’overhead di rete.

In particolare calcola:

* la dimensione in byte dei messaggi JSON scambiati tra i componenti del sistema;
* l’impatto del payload crittografico sul canale di comunicazione.

La funzione principale serializza gli oggetti del protocollo e ne misura la dimensione in UTF-8, consentendo di stimare l’efficienza del formato dati utilizzato.

# Obiettivo delle misurazioni

Queste analisi non sono parte del protocollo funzionale, ma servono a:

* valutare l’efficienza del sistema;
* supportare la sezione sperimentale della relazione (WP4 / Capitolo 6);
* dimostrare la scalabilità del prototipo;
* quantificare overhead crittografico e di rete.


## Cifratura ibrida

La scheda di voto non viene cifrata direttamente con RSA.

Il client del votante:

1. genera una chiave simmetrica temporanea;
2. cifra la scheda con AES-GCM;
3. cifra la chiave simmetrica con RSA-OAEP usando la chiave pubblica del Tallying Server;
4. invia all’Election Server la scheda cifrata e la chiave di sessione cifrata.

L’Election Server può registrare il voto, ma non può leggerne il contenuto. Solo il Tallying Server possiede la chiave privata necessaria a recuperare la chiave simmetrica e decifrare la scheda.

## Revoting

Il sistema supporta il cambio voto durante la finestra elettorale.

Uno stesso votante può inviare più schede usando lo stesso token revotable. L’Election Server mantiene lo stato delle schede associate al token:

* `active`: scheda attualmente valida;
* `replaced`: scheda sostituita da una votazione successiva.

Alla chiusura dell’elezione viene conteggiata solo l’ultima scheda valida per ciascun token.

## Struttura del progetto

```
project/
│
├── config.py
├── models.py
├── crypto_utils.py
├── generate_keys.py
├── costoopcrittografiche.py
├── measurejson.py
│
├── auth_registration_server.py
├── election_server.py
├── tallying_server.py
├── audit.py
├── demo_client.py
│
├── tamper_bulletin_board.py
├── tamper_votes.py
├── tamper_tally_result.py
├── tamper_token.py
├── replay_attack.py
│
├── data/
│   ├── authorized_students.json
│   ├── issued_tokens.json
│   ├── votes.json
│   ├── bulletin_board.json
│   ├── election_log.json
│   └── tally_result.json
│
├── keys/
│   ├── auth_private.pem
│   ├── auth_public.pem
│   ├── election_private.pem
│   ├── election_public.pem
│   ├── tally_private.pem
│   └── tally_public.pem
│
├── requirements.txt
├── .gitignore
└── README.md
```

## File JSON utilizzati

La cartella `data/` simula un database leggero del prototipo.

* `authorized_students.json`: contiene la lista degli studenti autorizzati o non autorizzati al voto. È il file dati preparato manualmente.
* `issued_tokens.json`: contiene i token già emessi dall’Authentication & Registration Server. Serve a evitare token multipli indipendenti per lo stesso studente.
* `votes.json`: contiene le schede cifrate ricevute dall’Election Server e il relativo stato `active` o `replaced`.
* `bulletin_board.json`: simula la Bulletin Board pubblica e contiene le receipt pubblicate.
* `election_log.json`: contiene gli eventi rilevanti registrati dal Logging Component.
* `tally_result.json`: contiene il risultato finale firmato dal Tallying Server.

I file `issued_tokens.json`, `votes.json`, `bulletin_board.json`, `election_log.json` e `tally_result.json` vengono generati o aggiornati automaticamente durante l’esecuzione della demo.

## Installazione

Clonare la repository:

```bash
git clone <repository-url>
cd <repository-name>
```

Creare un ambiente virtuale:

```bash
python3 -m venv venv
source venv/bin/activate
```

Installare le dipendenze:

```bash
pip install -r requirements.txt
```

Se `requirements.txt` non è ancora presente, installare manualmente:

```bash
pip install Flask requests cryptography
```

e poi generarlo con:

```bash
pip freeze > requirements.txt
```

Ogni volta che si apre un nuovo terminale per lavorare al progetto, bisogna riattivare l’ambiente virtuale:

```bash
source venv/bin/activate
```

## Generazione delle chiavi

Prima di eseguire il prototipo, generare le chiavi RSA:

```bash
python3 generate_keys.py
```

Lo script genera le coppie di chiavi per:

* Authentication & Registration Server;
* Election Server;
* Tallying Server.

Le chiavi private vengono protette tramite passphrase. Durante la generazione, il terminale richiede una passphrase per ciascuna chiave privata:

* `auth_private.pem`
* `election_private.pem`
* `tally_private.pem`

Per semplicità nella demo è possibile usare la stessa passphrase per tutte e tre, ma non deve essere salvata nel codice né caricata su GitHub.

Le chiavi vengono salvate nella cartella `keys/`.

## Esecuzione della demo

Per eseguire la demo completa servono quattro terminali separati.

In ogni terminale entrare nella cartella del progetto e attivare l’ambiente virtuale:

```bash
cd <repository-name>
source venv/bin/activate
```

### Terminale 1: Authentication & Registration Server

```bash
python3 auth_registration_server.py
```

Inserire la passphrase della chiave privata `auth_private.pem`.

Il server viene avviato su:

```text
http://127.0.0.1:5001
```

### Terminale 2: Election Server

```bash
python3 election_server.py
```

Inserire la passphrase della chiave privata `election_private.pem`.

Il server viene avviato su:

```text
http://127.0.0.1:5002
```

### Terminale 3: Tallying Server

```bash
python3 tallying_server.py
```

Inserire la passphrase della chiave privata `tally_private.pem`.

Il server viene avviato su:

```text
http://127.0.0.1:5003
```

### Terminale 4: Demo Client

Quando i tre server sono attivi, eseguire:

```bash
python3 demo_client.py
```

La demo esegue automaticamente:

1. controllo dei server attivi;
2. test negativo su uno studente non idoneo;
3. autenticazione di uno studente autorizzato;
4. emissione del token firmato revotable;
5. primo voto;
6. revoting;
7. pubblicazione delle receipt sulla Bulletin Board;
8. chiusura dell’elezione;
9. scrutinio tramite Tallying Server;
10. audit finale.

## Scenario dimostrato

La demo principale usa uno studente autorizzato, ad esempio:

```text
student_id = s001
credentials = password001
```

Il flusso dimostrato è:

1. lo studente `s028`, marcato come `eligible = false`, tenta di autenticarsi e viene rifiutato;
2. lo studente `s001`, marcato come `eligible = true`, si autentica correttamente;
3. `s001` riceve un token firmato revotable;
4. `s001` vota inizialmente per il candidato 1;
5. `s001` effettua revoting e cambia preferenza votando per il candidato 2;
6. la prima receipt viene marcata come `replaced`;
7. la seconda receipt viene marcata come `active`;
8. alla chiusura dell’elezione viene conteggiato solo il voto finale valido;
9. il risultato finale assegna un voto al candidato 2;
10. l’Audit Module verifica la coerenza del processo e produce `AUDIT PASSED`.

## Esecuzione dell’audit separatamente

Dopo aver eseguito la demo completa, è possibile rieseguire solo l’audit con:

```bash
python3 audit.py
```

L’audit controlla:

* presenza delle receipt sulla Bulletin Board;
* coerenza tra `votes.json` e `bulletin_board.json`;
* presenza di un solo voto `active` per ciascun pseudonimo;
* coerenza tra numero di voti `active` e `total_valid_votes`;
* coerenza tra somma dei voti dei candidati e totale dei voti validi;
* presenza della firma digitale del Tallying Server;
* presenza di eventi nel log.

L’audit non decifra i voti e non conosce la preferenza espressa dal votante.

## Test di manipolazione e attacchi simulati

Il progetto include alcuni script per simulare manipolazioni o comportamenti malevoli. Questi test devono essere eseguiti separatamente rispetto alla demo principale.

La demo principale deve concludersi con:

```text
AUDIT PASSED
```

Gli script di manipolazione vengono eseguiti dopo la demo per verificare che l’Audit Module o i controlli runtime rilevino anomalie.

### Riepilogo degli scenari testati

| Scenario                    | Script / comando                                                                   | Risultato atteso                                            |
| --------------------------- | ---------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| Studente non idoneo         | `python3 demo_client.py`                                                           | Lo studente `s028` viene rifiutato                          |
| Revoting                    | `python3 demo_client.py`                                                           | `R001` diventa `replaced`, `R002` resta `active`            |
| Token alterato              | `python3 tamper_token.py`                                                          | L’Election Server rifiuta il voto                           |
| Replay attack               | `python3 replay_attack.py`                                                         | Il secondo invio dello stesso `VoteMessage` viene rifiutato |
| Bulletin Board manipolata   | `python3 demo_client.py` → `python3 tamper_bulletin_board.py` → `python3 audit.py` | `AUDIT FAILED`                                              |
| Database voti manipolato    | `python3 demo_client.py` → `python3 tamper_votes.py` → `python3 audit.py`          | `AUDIT FAILED`                                              |
| Risultato finale manipolato | `python3 demo_client.py` → `python3 tamper_tally_result.py` → `python3 audit.py`   | `AUDIT FAILED`                                              |

### Manipolazione della Bulletin Board

Simula una modifica non autorizzata delle receipt pubblicate.

```bash
python3 demo_client.py
python3 tamper_bulletin_board.py
python3 audit.py
```

Risultato atteso:

```text
AUDIT FAILED
```

L’audit dovrebbe rilevare un’incoerenza tra lo stato delle receipt pubblicate sulla Bulletin Board e lo stato dei voti registrati in `votes.json`.

### Manipolazione del database dei voti

Simula una modifica di `votes.json`, ad esempio trasformando un voto `replaced` in `active`.

```bash
python3 demo_client.py
python3 tamper_votes.py
python3 audit.py
```

Risultato atteso:

```text
AUDIT FAILED
```

L’audit dovrebbe rilevare che per lo stesso pseudonimo risultano più voti `active` oppure che gli stati non sono coerenti con la Bulletin Board.

### Manipolazione del risultato finale

Simula una modifica non autorizzata di `tally_result.json`.

```bash
python3 demo_client.py
python3 tamper_tally_result.py
python3 audit.py
```

Risultato atteso:

```text
AUDIT FAILED
```

L’audit dovrebbe rilevare un’incoerenza tra la somma dei voti dei candidati e `total_valid_votes`.

### Token alterato

Simula un attaccante che modifica il contenuto di un token firmato prima di inviare il voto.

```bash
python3 tamper_token.py
```

Risultato atteso:

```text
TEST SUPERATO
```

L’Election Server deve rifiutare il voto perché, dopo la modifica del token, la firma dell’Authentication & Registration Server non è più valida.

### Replay attack

Simula un attaccante che intercetta un `VoteMessage` valido e prova a reinviarlo identico una seconda volta.

```bash
python3 replay_attack.py
```

Risultato atteso:

```text
Status code primo invio: 200
Status code secondo invio: 403
TEST SUPERATO: replay attack rilevato e rifiutato correttamente.
```

Il primo invio viene accettato perché il messaggio è valido. Il secondo invio viene rifiutato perché contiene lo stesso `nonce` già utilizzato. Questo dimostra che l’Election Server mantiene traccia dei nonce già visti e impedisce il riutilizzo fraudolento di un messaggio valido.

## Assunzioni del prototipo

Il prototipo è una versione semplificata e didattica del sistema.

Si assume che:

* le comunicazioni avvengano su canali TLS;
* le chiavi pubbliche siano distribuite tramite una PKI universitaria;
* nel prototipo la PKI sia simulata tramite file locali;
* gli studenti autorizzati siano contenuti in una lista JSON locale;
* il client del votante sia affidabile durante la generazione e cifratura della scheda;
* il Tallying Server protegga correttamente la propria chiave privata;
* i server vengano eseguiti localmente su porte diverse.

## Limitazioni

Il sistema non garantisce anonimato totale nei confronti dell’Election Server, perché quest’ultimo deve collegare le schede inviate con lo stesso token/pseudonimo per gestire il revoting. Il sistema supporta invece pseudonimato e separazione tra identità reale e voto cifrato.

Il meccanismo di revoting mitiga parzialmente coercizione e compravendita del voto, ma non elimina completamente il rischio, poiché un attaccante potrebbe continuare a monitorare il votante fino alla chiusura dell’elezione.

L’Audit Module può rilevare incoerenze tra receipt, log, Bulletin Board e risultato finale, ma non può rilevare un voto completamente omesso dall’Election Server se non viene generata alcuna receipt o evidenza verificabile.

Il prototipo non implementa una PKI reale, una Certification Authority completa, TLS reale configurato a livello applicativo o un database distribuito.

## File da non caricare su GitHub

La repository non deve contenere chiavi private, ambiente virtuale o file generati automaticamente dalla demo.

Nel file `.gitignore` dovrebbero essere presenti almeno:

```gitignore
venv/
__pycache__/
*.pyc
keys/
*.pem
.env
data/issued_tokens.json
data/votes.json
data/bulletin_board.json
data/election_log.json
data/tally_result.json
```

Il file `data/authorized_students.json` può invece essere incluso nella repository come dataset dimostrativo.

## Autori

* Francesca Iannace
* Ludmilla Tudino
