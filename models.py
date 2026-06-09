"""
models.py

Questo modulo definisce le strutture dei principali messaggi usati
nel prototipo di votazione elettronica universitaria.

IMPORTANTE:
- Qui NON vengono eseguite operazioni crittografiche.
- Le firme digitali, la cifratura, la decifratura e gli hash
  vengono implementati in crypto_utils.py.
- Questo file serve solo a costruire in modo ordinato i dizionari
  che rappresentano i messaggi del protocollo.

Funzioni principali:
- create_auth_request() crea la richiesta di login/autenticazione.
- create_token() crea il token non ancora firmato.
- create_signed_token() aggiunge la firma dell’Authentication Server.
- create_ballot() crea la scheda in chiaro con il candidato scelto.
- create_encrypted_ballot() rappresenta la scheda cifrata.
- create_vote_message() crea il messaggio inviato all’Election Server.
- create_receipt() crea la receipt pubblicabile sulla Bulletin Board.
- create_tally_input() crea il pacchetto di voti finali validi per il Tallying Server.
- create_tally_result() crea il risultato finale firmato.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List
from uuid import uuid4

from config import ELECTION_ID, CANDIDATES, VOTE_STATUS_ACTIVE


def current_timestamp() -> str:
    """
    Restituisce il timestamp corrente in formato ISO 8601, usando UTC.

    Il timestamp viene usato nei messaggi del protocollo per indicare
    quando una richiesta, un voto o una receipt sono stati generati.
    """
    return datetime.now(timezone.utc).isoformat()


def generate_nonce() -> str:
    """
    Genera un nonce casuale.

    Il nonce è un valore unico e non prevedibile usato per ridurre
    il rischio di replay attack, cioè il riutilizzo di messaggi validi
    già inviati in precedenza.
    """
    return str(uuid4())


def create_auth_request(student_id: str, credentials: str) -> Dict[str, Any]:
    """
    Crea la richiesta di autenticazione.

    Questo messaggio viene inviato dal votante all'Authentication & Registration
    Server per autenticarsi e richiedere una credenziale di voto.

    Campi principali:
    - student_id: identificativo dello studente;
    - credentials: credenziali universitarie, simulate nel prototipo;
    - election_id: identificativo dell'elezione;
    - timestamp: momento di creazione del messaggio;
    - nonce: valore casuale anti-replay.
    """
    return {
        "student_id": student_id,
        "credentials": credentials,
        "election_id": ELECTION_ID,
        "timestamp": current_timestamp(),
        "nonce": generate_nonce(),
    }


def create_token(
    pseudonym: str,
    issue_time: str,
    expiry_time: str,
) -> Dict[str, Any]:
    """
    Crea il contenuto del token di voto non ancora firmato.

    Il token contiene uno pseudonimo e non l'identità reale del votante.
    In questo modo il votante può dimostrare di essere autorizzato a votare
    senza esporre direttamente la propria identità all'Election Server.

    Il token verrà poi firmato dall'Authentication & Registration Server.
    """
    return {
        "pseudonym": pseudonym,
        "election_id": ELECTION_ID,
        "issue_time": issue_time,
        "expiry_time": expiry_time,
        "nonce": generate_nonce(),
    }


def create_signed_token(token: Dict[str, Any], signature_auth: str) -> Dict[str, Any]:
    """
    Crea il token firmato.

    La firma signature_auth viene prodotta in crypto_utils.py usando
    la chiave privata dell'Authentication & Registration Server.

    L'Election Server userà la chiave pubblica corrispondente per verificare
    che il token sia autentico e non sia stato modificato.
    """
    return {
        "token": token,
        "signature_auth": signature_auth,
    }


def create_ballot(candidate_id: int) -> Dict[str, Any]:
    """
    Crea la scheda elettorale in chiaro.

    La scheda contiene la preferenza del votante, cioè l'identificativo
    di uno dei tre candidati disponibili.

    Prima di essere inviata all'Election Server, questa scheda deve essere
    cifrata tramite cifratura ibrida.
    """
    if candidate_id not in CANDIDATES:
        raise ValueError(f"candidate_id non valido: {candidate_id}")

    return {
        "candidate_id": candidate_id,
        "election_id": ELECTION_ID,
    }


def create_encrypted_ballot(
    encrypted_vote: str,
    encrypted_session_key: str,
    encryption_metadata: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Crea la struttura della scheda cifrata.

    Questa struttura rappresenta il risultato della cifratura ibrida:
    - encrypted_vote: scheda cifrata con AES-GCM;
    - encrypted_session_key: chiave AES cifrata con RSA-OAEP usando PK_tally;
    - encryption_metadata: metadati necessari alla decifratura,
      ad esempio nonce AES-GCM o algoritmo usato.

    L'Election Server memorizza questa struttura, ma non può decifrarla.
    Solo il Tallying Server possiede la chiave privata per recuperare
    la chiave simmetrica e leggere il voto.
    """
    return {
        "encrypted_vote": encrypted_vote,
        "encrypted_session_key": encrypted_session_key,
        "encryption_metadata": encryption_metadata,
    }


def create_vote_message(
    signed_token: Dict[str, Any],
    encrypted_ballot: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Crea il messaggio di voto inviato all'Election Server.

    Il messaggio contiene:
    - il token firmato, che dimostra l'autorizzazione al voto;
    - la scheda cifrata, che protegge la segretezza della preferenza;
    - timestamp e nonce, usati per mitigare replay attack.

    Il votante non firma direttamente la scheda con una propria chiave privata:
    l'autorizzazione è garantita dal token firmato dall'Authentication & Registration Server.
    """
    return {
        "signed_token": signed_token,
        "encrypted_ballot": encrypted_ballot,
        "timestamp": current_timestamp(),
        "nonce": generate_nonce(),
    }


def create_receipt(
    receipt_id: str,
    ballot_hash: str,
    status: str = VOTE_STATUS_ACTIVE,
) -> Dict[str, Any]:
    """
    Crea la receipt pubblicabile sulla Bulletin Board.

    La receipt è una ricevuta crittografica che permette al votante
    di verificare che il proprio voto sia stato registrato.

    Non contiene:
    - identità reale del votante;
    - candidato scelto;
    - contenuto della scheda in chiaro.

    Con il revoting, lo stato può essere:
    - active: voto attualmente valido;
    - replaced: voto sostituito da una sottomissione successiva.
    """
    return {
        "receipt_id": receipt_id,
        "election_id": ELECTION_ID,
        "ballot_hash": ballot_hash,
        "timestamp": current_timestamp(),
        "status": status,
    }


def create_tally_input(
    active_ballots: List[Dict[str, Any]],
    signature_election: str,
) -> Dict[str, Any]:
    """
    Crea il TallyInput inviato dall'Election Server al Tallying Server.

    active_ballots contiene solo le schede cifrate finali valide,
    cioè una sola scheda active per ciascun token revotable.

    signature_election è la firma prodotta dall'Election Server,
    usata dal Tallying Server per verificare autenticità e integrità
    del pacchetto ricevuto.
    """
    return {
        "election_id": ELECTION_ID,
        "active_ballots": active_ballots,
        "timestamp": current_timestamp(),
        "signature_election": signature_election,
    }


def create_tally_result(
    candidate_1_votes: int,
    candidate_2_votes: int,
    candidate_3_votes: int,
    signature_tally: str,
) -> Dict[str, Any]:
    """
    Crea il risultato finale dello scrutinio.

    Il risultato contiene il numero di voti ottenuti da ciascuno
    dei tre candidati, il totale dei voti validi e la firma digitale
    del Tallying Server.

    La firma signature_tally viene prodotta in crypto_utils.py usando
    la chiave privata del Tallying Server e consente la verifica pubblica
    del risultato.
    """
    total_valid_votes = candidate_1_votes + candidate_2_votes + candidate_3_votes

    return {
        "election_id": ELECTION_ID,
        "candidate_1_votes": candidate_1_votes,
        "candidate_2_votes": candidate_2_votes,
        "candidate_3_votes": candidate_3_votes,
        "total_valid_votes": total_valid_votes,
        "timestamp": current_timestamp(),
        "signature_tally": signature_tally,
    }


def validate_vote_status(status: str, valid_statuses: set[str]) -> bool:
    """
    Controlla se lo stato di un voto è valido.

    Serve per evitare che nel sistema vengano salvati stati non previsti.
    Gli stati ammessi sono definiti in config.py.
    """
    return status in valid_statuses
