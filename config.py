from pathlib import Path

#File di configurazione globale del prototipo di voto elettronico.

#Qui vengono definite tutte le costanti condivise dagli altri moduli:
#- identificativo dell'elezione;
#- candidati;
#- percorsi dei file;
#- percorsi delle chiavi crittografiche;
#- stati del voto;
#- parametri di sicurezza.

#L'obiettivo è evitare di scrivere gli stessi valori più volte nei vari file.

# ============================================================
# Parametri dell'elezione
# ============================================================

# Identificativo univoco dell'elezione.
# Serve per evitare che token o voti generati per un'altra elezione
# possano essere riutilizzati in questa.
ELECTION_ID = "unisa-election-2026"

# Candidati disponibili.
# Nel vostro progetto avete scelto una votazione a scelta singola
# tra tre candidati fissi.
CANDIDATES = {
    1: "Candidato 1",
    2: "Candidato 2",
    3: "Candidato 3",
}

# Durata del token di voto, in minuti.
# Dopo questo intervallo, il token non dovrebbe più essere accettato.
TOKEN_EXPIRATION_MINUTES = 120


# ============================================================
# Cartelle principali del progetto
# ============================================================

# BASE_DIR indica la cartella in cui si trova questo file.
# Usarlo evita problemi se il progetto viene eseguito da directory diverse.
BASE_DIR = Path(__file__).resolve().parent

# Cartella in cui verranno salvate le chiavi RSA.
KEYS_DIR = BASE_DIR / "keys"

# Cartella in cui verranno salvati i file JSON del prototipo.
DATA_DIR = BASE_DIR / "data"


# ============================================================
# Percorsi delle chiavi crittografiche
# ============================================================

# Chiavi dell'Authentication & Registration Server.
# La chiave privata firma i token di voto.
# La chiave pubblica viene usata dall'Election Server per verificarli.
AUTH_PRIVATE_KEY_PATH = KEYS_DIR / "auth_private.pem"
AUTH_PUBLIC_KEY_PATH = KEYS_DIR / "auth_public.pem"

# Chiavi dell'Election Server.
# La chiave privata firma il TallyInput, cioè l'insieme dei voti finali validi
# inviati al Tallying Server.
# La chiave pubblica viene usata dal Tallying Server per verificare l'origine
# e l'integrità del TallyInput.
ELECTION_PRIVATE_KEY_PATH = KEYS_DIR / "election_private.pem"
ELECTION_PUBLIC_KEY_PATH = KEYS_DIR / "election_public.pem"

# Chiavi del Tallying Server.
# La chiave pubblica viene usata dal client/votante per cifrare la chiave
# simmetrica della scheda.
# La chiave privata viene usata dal Tallying Server per decifrare le schede.
TALLY_PRIVATE_KEY_PATH = KEYS_DIR / "tally_private.pem"
TALLY_PUBLIC_KEY_PATH = KEYS_DIR / "tally_public.pem"


# ============================================================
# Percorsi dei file dati
# ============================================================

# Lista degli studenti autorizzati al voto.
# Nel prototipo simula la lista ufficiale fornita dall'università.
AUTHORIZED_STUDENTS_FILE = DATA_DIR / "authorized_students.json"

# File in cui l'Election Server salva le schede cifrate ricevute.
# Conterrà anche lo stato active/replaced per gestire il revoting.
VOTES_FILE = DATA_DIR / "votes.json"

# File che simula la Bulletin Board pubblica.
# Qui vengono pubblicate le receipt e il risultato finale firmato.
BULLETIN_BOARD_FILE = DATA_DIR / "bulletin_board.json"

# File di log del processo elettorale.
# Serve a registrare eventi importanti per audit e verificabilità.
ELECTION_LOG_FILE = DATA_DIR / "election_log.json"

# File contenente il risultato finale prodotto dal Tallying Server.
TALLY_RESULT_FILE = DATA_DIR / "tally_result.json"


# ============================================================
# Stati del voto
# ============================================================

# Stato della scheda attualmente valida per un certo token revotable.
VOTE_STATUS_ACTIVE = "active"

# Stato delle schede precedenti sostituite da un voto successivo.
VOTE_STATUS_REPLACED = "replaced"

# Stato di eventuali voti rifiutati, ad esempio per token invalido,
# messaggio malformato o replay.
VOTE_STATUS_REJECTED = "rejected"

# Insieme degli stati ammessi.
# Utile per controllare che non vengano usati stati non previsti.
VALID_VOTE_STATUSES = {
    VOTE_STATUS_ACTIVE,
    VOTE_STATUS_REPLACED,
    VOTE_STATUS_REJECTED,
}


# ============================================================
# Parametri crittografici
# ============================================================

# Dimensione delle chiavi RSA.
# 2048 bit è una scelta standard per un prototipo didattico.
RSA_KEY_SIZE = 2048

# Esponente pubblico RSA comunemente raccomandato.
RSA_PUBLIC_EXPONENT = 65537

# Dimensione della chiave AES.
# 32 byte = 256 bit.
AES_KEY_SIZE_BYTES = 32

# Dimensione del nonce per AES-GCM.
# 12 byte è la dimensione comunemente raccomandata.
AES_GCM_NONCE_SIZE = 12

# Algoritmo hash usato per receipt e digest.
HASH_ALGORITHM = "SHA-256"


# ============================================================
# Assunzioni del prototipo
# ============================================================

# Nel modello teorico assumete TLS per proteggere i canali.
# Nel prototipo potete non configurare HTTPS reale, ma dichiarare
# che TLS è assunto a livello di modello.
USE_TLS_ASSUMED = True

# Nel modello teorico usate una PKI con Certification Authority universitaria.
# Nel prototipo la simulate caricando chiavi pubbliche da file locali fidati.
PKI_SIMULATED = True
