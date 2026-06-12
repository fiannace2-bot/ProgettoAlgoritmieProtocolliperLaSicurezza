"""
election_server.py

Server Flask che simula l'Election Server del prototipo.

Funzioni principali:
- riceve VoteMessage dal votante;
- verifica il SignedToken rilasciato dall'Authentication & Registration Server;
- controlla election_id, scadenza del token e replay del messaggio;
- salva la scheda cifrata;
- gestisce il revoting tramite stati active/replaced;
- genera una receipt crittografica;
- pubblica la receipt sulla Bulletin Board;
- registra eventi nel Logging Component;
- alla chiusura dell'elezione crea un TallyInput firmato per il Tallying Server.
"""

import json
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
from typing import Any, Dict, List

from flask import Flask, jsonify, request

from config import (
    ELECTION_ID,
    VOTES_FILE,
    BULLETIN_BOARD_FILE,
    ELECTION_LOG_FILE,
    AUTH_PUBLIC_KEY_PATH,
    ELECTION_PRIVATE_KEY_PATH,
    VOTE_STATUS_ACTIVE,
    VOTE_STATUS_REPLACED,
)

from crypto_utils import (
    load_public_key,
    load_private_key,
    verify_signature,
    sign_data,
    hash_data,
)

from models import create_receipt, create_tally_input


app = Flask(__name__)


# Cache delle chiavi, così non vengono ricaricate continuamente.
_auth_public_key_cache = None
_election_private_key_cache = None


# Insieme dei nonce già visti.
# Serve per mitigare replay attack durante la stessa esecuzione del server.
# Per un prototipo va bene; per persistenza reale andrebbe salvato su file.
_seen_message_nonces = set()


# ============================================================
# Funzioni JSON
# ============================================================

def load_json_file(path: Path, default_value):
    """
    Carica un file JSON.

    Se il file non esiste, restituisce default_value.
    """
    if not path.exists():
        return default_value

    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def save_json_file(path: Path, data) -> None:
    """
    Salva dati in formato JSON, creando la cartella se necessario.
    """
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


# ============================================================
# Caricamento chiavi
# ============================================================

def get_auth_public_key():
    """
    Carica la chiave pubblica dell'Authentication & Registration Server.

    Serve per verificare la firma dei token.
    """
    global _auth_public_key_cache

    if _auth_public_key_cache is not None:
        return _auth_public_key_cache

    _auth_public_key_cache = load_public_key(AUTH_PUBLIC_KEY_PATH)
    return _auth_public_key_cache


def get_election_private_key():
    """
    Carica la chiave privata dell'Election Server.

    L'utente ha al massimo 3 tentativi per inserire la passphrase corretta.
    Se la passphrase è errata per 3 volte, il server non viene avviato.
    """
    global _election_private_key_cache

    if _election_private_key_cache is not None:
        return _election_private_key_cache

    max_attempts = 3

    for attempt in range(1, max_attempts + 1):
        passphrase = getpass(
            f"Inserisci passphrase della chiave privata election_private.pem "
            f"(tentativo {attempt}/{max_attempts}): "
        )

        try:
            _election_private_key_cache = load_private_key(
                ELECTION_PRIVATE_KEY_PATH,
                passphrase=passphrase,
            )

            print("Chiave privata election caricata correttamente.")
            return _election_private_key_cache

        except ValueError:
            remaining_attempts = max_attempts - attempt

            if remaining_attempts > 0:
                print(
                    f"Passphrase errata. Tentativi rimanenti: {remaining_attempts}."
                )
            else:
                print(
                    "Passphrase errata per 3 volte. "
                    "Avvio dell'Election Server annullato."
                )
                raise SystemExit(1)


# ============================================================
# Logging e Bulletin Board
# ============================================================

def append_log(event_type: str, details: Dict[str, Any]) -> None:
    """
    Aggiunge un evento al log elettorale.

    Questo simula il Logging Component integrato nell'Election Server.
    """
    logs = load_json_file(ELECTION_LOG_FILE, [])

    log_entry = {
        "event": event_type,
        "timestamp": current_timestamp(),
        "details": details,
    }

    logs.append(log_entry)
    save_json_file(ELECTION_LOG_FILE, logs)


def publish_receipt(receipt: Dict[str, Any]) -> None:
    """
    Pubblica una receipt sulla Bulletin Board.

    La Bulletin Board è simulata dal file data/bulletin_board.json.
    """
    bulletin_board = load_json_file(BULLETIN_BOARD_FILE, [])
    bulletin_board.append(receipt)
    save_json_file(BULLETIN_BOARD_FILE, bulletin_board)


def update_bulletin_receipt_status(receipt_id: str, new_status: str) -> None:
    """
    Aggiorna lo stato di una receipt già pubblicata sulla Bulletin Board.

    Serve per marcare come replaced una receipt precedente in caso di revoting.
    """
    bulletin_board = load_json_file(BULLETIN_BOARD_FILE, [])

    for receipt in bulletin_board:
        if receipt.get("receipt_id") == receipt_id:
            receipt["status"] = new_status

    save_json_file(BULLETIN_BOARD_FILE, bulletin_board)


# ============================================================
# Utility protocollo
# ============================================================

def current_timestamp() -> str:
    """
    Restituisce il timestamp corrente in UTC.
    """
    return datetime.now(timezone.utc).isoformat()


def parse_timestamp(timestamp: str) -> datetime:
    """
    Converte una stringa ISO 8601 in oggetto datetime.

    Gestisce anche eventuale suffisso Z.
    """
    if timestamp.endswith("Z"):
        timestamp = timestamp.replace("Z", "+00:00")

    return datetime.fromisoformat(timestamp)


def validate_signed_token(signed_token: Dict[str, Any]) -> Dict[str, Any]:
    """
    Verifica il SignedToken ricevuto dal votante.

    Controlli:
    - struttura del token;
    - firma dell'Authentication & Registration Server;
    - election_id corretto;
    - token non scaduto.

    Se valido, restituisce il contenuto del token.
    """
    if "token" not in signed_token or "signature_auth" not in signed_token:
        raise ValueError("SignedToken malformato.")

    token = signed_token["token"]
    signature_auth = signed_token["signature_auth"]

    auth_public_key = get_auth_public_key()

    valid_signature = verify_signature(
        auth_public_key,
        token,
        signature_auth,
    )

    if not valid_signature:
        raise PermissionError("Firma del token non valida.")

    if token.get("election_id") != ELECTION_ID:
        raise PermissionError("Token non valido per questa elezione.")

    expiry_time = parse_timestamp(token["expiry_time"])

    if datetime.now(timezone.utc) > expiry_time:
        raise PermissionError("Token scaduto.")

    return token


def validate_vote_message(vote_message: Dict[str, Any]) -> Dict[str, Any]:
    """
    Valida il VoteMessage ricevuto.

    Controlla:
    - presenza dei campi principali;
    - token valido;
    - encrypted_ballot presente;
    - nonce non già visto.
    """
    required_fields = ["signed_token", "encrypted_ballot", "timestamp", "nonce"]

    for field in required_fields:
        if field not in vote_message:
            raise ValueError(f"Campo mancante nel VoteMessage: {field}")

    message_nonce = vote_message["nonce"]

    if message_nonce in _seen_message_nonces:
        raise PermissionError("Replay rilevato: nonce gia' utilizzato.")

    _seen_message_nonces.add(message_nonce)

    encrypted_ballot = vote_message["encrypted_ballot"]

    required_ballot_fields = [
        "encrypted_vote",
        "encrypted_session_key",
        "encryption_metadata",
    ]

    for field in required_ballot_fields:
        if field not in encrypted_ballot:
            raise ValueError(f"Campo mancante in EncryptedBallot: {field}")

    token = validate_signed_token(vote_message["signed_token"])

    return token


def generate_receipt_id(votes: List[Dict[str, Any]]) -> str:
    """
    Genera un identificativo semplice per la receipt.
    """
    return f"R{len(votes) + 1:03d}"


# ============================================================
# Endpoint Flask
# ============================================================

@app.route("/health", methods=["GET"])
def health():
    """
    Endpoint di test per verificare che il server sia attivo.
    """
    return jsonify(
        {
            "status": "ok",
            "server": "election_server",
        }
    ), 200


@app.route("/cast_vote", methods=["POST"])
def cast_vote():
    """
    Endpoint per ricevere un VoteMessage.

    Input atteso:
    {
        "signed_token": {...},
        "encrypted_ballot": {...},
        "timestamp": "...",
        "nonce": "..."
    }
    """
    vote_message = request.get_json(silent=True)

    if not vote_message:
        return jsonify({"error": "Payload vuoto o JSON non valido."}), 400

    try:
        token = validate_vote_message(vote_message)
        pseudonym = token["pseudonym"]

        votes = load_json_file(VOTES_FILE, [])

        # Revoting:
        # se esiste già un voto active per lo stesso pseudonym,
        # viene marcato come replaced.
        for old_vote in votes:
            if (
                old_vote.get("pseudonym") == pseudonym
                and old_vote.get("status") == VOTE_STATUS_ACTIVE
            ):
                old_vote["status"] = VOTE_STATUS_REPLACED

                update_bulletin_receipt_status(
                    old_vote["receipt_id"],
                    VOTE_STATUS_REPLACED,
                )

                append_log(
                    "VOTE_REPLACED",
                    {
                        "pseudonym": pseudonym,
                        "old_receipt_id": old_vote["receipt_id"],
                    },
                )

        receipt_id = generate_receipt_id(votes)
        timestamp = current_timestamp()

        ballot_hash = hash_data(
            {
                "encrypted_ballot": vote_message["encrypted_ballot"],
                "timestamp": vote_message["timestamp"],
                "nonce": vote_message["nonce"],
            }
        )

        receipt = create_receipt(
            receipt_id=receipt_id,
            ballot_hash=ballot_hash,
            status=VOTE_STATUS_ACTIVE,
        )

        new_vote_entry = {
            "pseudonym": pseudonym,
            "encrypted_ballot": vote_message["encrypted_ballot"],
            "receipt_id": receipt_id,
            "timestamp": timestamp,
            "status": VOTE_STATUS_ACTIVE,
        }

        votes.append(new_vote_entry)
        save_json_file(VOTES_FILE, votes)

        publish_receipt(receipt)

        append_log(
            "VOTE_ACCEPTED",
            {
                "pseudonym": pseudonym,
                "receipt_id": receipt_id,
            },
        )

        return jsonify(
            {
                "message": "Voto registrato con successo.",
                "receipt": receipt,
            }
        ), 200

    except PermissionError as error:
        append_log(
            "VOTE_REJECTED",
            {
                "reason": str(error),
            },
        )
        return jsonify({"error": str(error)}), 403

    except ValueError as error:
        append_log(
            "VOTE_REJECTED",
            {
                "reason": str(error),
            },
        )
        return jsonify({"error": str(error)}), 400

    except Exception as error:
        return jsonify({"error": f"Errore interno: {str(error)}"}), 500


@app.route("/bulletin_board", methods=["GET"])
def get_bulletin_board():
    """
    Restituisce il contenuto della Bulletin Board.
    """
    bulletin_board = load_json_file(BULLETIN_BOARD_FILE, [])
    return jsonify(bulletin_board), 200


@app.route("/votes", methods=["GET"])
def get_votes_summary():
    """
    Restituisce un riassunto dei voti ricevuti.

    Non restituisce voti in chiaro, ma solo conteggi e stati.
    """
    votes = load_json_file(VOTES_FILE, [])
    active_votes = [
        vote for vote in votes
        if vote.get("status") == VOTE_STATUS_ACTIVE
    ]

    replaced_votes = [
        vote for vote in votes
        if vote.get("status") == VOTE_STATUS_REPLACED
    ]

    return jsonify(
        {
            "total_votes_received": len(votes),
            "active_votes": len(active_votes),
            "replaced_votes": len(replaced_votes),
        }
    ), 200


@app.route("/close_election", methods=["POST"])
def close_election():
    """
    Chiude l'elezione e crea il TallyInput.

    Il TallyInput contiene solo le schede encrypted_ballot con status active.
    Viene firmato con la chiave privata dell'Election Server.
    """
    try:
        votes = load_json_file(VOTES_FILE, [])

        active_ballots = [
            vote["encrypted_ballot"]
            for vote in votes
            if vote.get("status") == VOTE_STATUS_ACTIVE
        ]

        # Prima creo una versione del TallyInput senza firma,
        # così posso firmare i dati principali.
        tally_input_payload = {
            "election_id": ELECTION_ID,
            "active_ballots": active_ballots,
            "timestamp": current_timestamp(),
        }

        election_private_key = get_election_private_key()

        signature_election = sign_data(
            election_private_key,
            tally_input_payload,
        )

        tally_input = create_tally_input(
            active_ballots=active_ballots,
            signature_election=signature_election,
        )

        # Importante: create_tally_input genera un nuovo timestamp.
        # Per evitare incoerenza tra dati firmati e dati inviati,
        # sostituiamo il timestamp con quello usato nella firma.
        tally_input["timestamp"] = tally_input_payload["timestamp"]

        append_log(
            "ELECTION_CLOSED",
            {
                "active_ballots": len(active_ballots),
            },
        )

        return jsonify(
            {
                "message": "Elezione chiusa. TallyInput creato.",
                "tally_input": tally_input,
            }
        ), 200

    except Exception as error:
        return jsonify({"error": f"Errore interno: {str(error)}"}), 500


if __name__ == "__main__":
    print("Caricamento chiave pubblica auth all'avvio del server...")
    get_auth_public_key()
    print("Chiave pubblica auth caricata correttamente.")

    print("Caricamento chiave privata election all'avvio del server...")
    get_election_private_key()
    print("Chiave privata election caricata correttamente.")

    app.run(
        host="127.0.0.1",
        port=5002,
        debug=True,
        use_reloader=False,
    )
