# Secure University E-Voting Prototype

Progetto per il corso di **Algoritmi e Protocolli per la Sicurezza**.

Il progetto implementa un prototipo semplificato di sistema di votazione elettronica remota per un’elezione universitaria a scelta singola tra tre candidati.

L’obiettivo è mostrare l’utilizzo di meccanismi crittografici e protocollari per supportare autenticazione, autorizzazione al voto, segretezza della scheda, revoting, verificabilità individuale, verificabilità universale e scrutinio finale.

## Architettura del prototipo

Nel modello concettuale il sistema distingue diverse funzioni logiche:

- Registration
- Authentication
- Election Server
- Bulletin Board
- Logging
- Tallying
- Audit

Nel prototipo alcune componenti sono accorpate per ridurre la complessità implementativa:

- **Authentication & Registration Server**: verifica le credenziali dello studente, controlla l’idoneità al voto e rilascia un token firmato revotable.
- **Election Server**: riceve le schede cifrate, verifica i token, gestisce il revoting, genera receipt, mantiene la Bulletin Board e il logging integrato.
- **Tallying Server**: riceve le sole schede finali valide, le decifra, calcola il risultato e lo firma digitalmente.
- **Audit Module**: verifica la coerenza tra Bulletin Board, log, schede valide e risultato finale firmato.

## Funzionalità principali

Il prototipo supporta:

- autenticazione dello studente tramite credenziali simulate;
- verifica dell’idoneità tramite lista locale di studenti autorizzati;
- test negativo per studente presente ma non idoneo al voto;
- emissione di token firmati revotable;
- cifratura ibrida della scheda di voto;
- invio del voto cifrato all’Election Server;
- revoting con regola dell’ultimo voto valido;
- generazione di receipt crittografiche;
- Bulletin Board pubblica logicamente append-only;
- scrutinio dei voti finali validi;
- firma digitale del risultato finale;
- audit finale tramite modulo dedicato.

## Meccanismi crittografici utilizzati

Il progetto utilizza:

- **RSA-PSS** per le firme digitali dei token, del TallyInput e del risultato finale;
- **RSA-OAEP** per cifrare la chiave simmetrica temporanea;
- **AES-GCM** per cifrare la scheda elettorale;
- **SHA-256** per generare hash e receipt;
- **timestamp e nonce** per mitigare replay attack;
- **passphrase** per proteggere le chiavi private salvate nei file PEM;
- **PKI simulata** tramite chiavi pubbliche distribuite localmente;
- **TLS assunto** nel modello teorico per proteggere i canali di comunicazione.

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

- `active`: scheda attualmente valida;
- `replaced`: scheda sostituita da una votazione successiva.

Alla chiusura dell’elezione viene conteggiata solo l’ultima scheda valida per ciascun token.

## Struttura del progetto

```text
project/
│
├── config.py
├── models.py
├── crypto_utils.py
├── generate_keys.py
│
├── auth_registration_server.py
├── election_server.py
├── tallying_server.py
├── audit.py
├── demo_client.py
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
