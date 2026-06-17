"""
tallying_server.py

Server Flask che simula il Tallying Server del prototipo.

Il Tallying Server entra in funzione alla chiusura dell'elezione.
Riceve dall'Election Server un TallyInput contenente solo le schede finali
valide, cioè quelle con stato active.

Funzioni principali:
- verifica la firma dell'Election Server sul TallyInput;
- decifra le schede cifrate usando la chiave privata del Tallying Server;
- conta i voti per i tre candidati;
- firma digitalmente il risultato finale;
- salva il risultato in data/tally_result.json.
"""

import json
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
from typing import Any, Dict, List

from flask import Flask, jsonify, request
import time

from config import (
    ELECTION_ID,
    CANDIDATES,
    ELECTION_PUBLIC_KEY_PATH,
    TALLY_PRIVATE_KEY_PATH,
    TALLY_RESULT_FILE,
)

from crypto_utils import (
    load_public_key,
    load_private_key,
    verify_signature,
    decrypt_ballot,
    sign_data,
)

from models import create_tally_result


# ============================================================
# Inizializzazione Flask
# ============================================================

app = Flask(__name__)


# ============================================================
# Cache delle chiavi
# ============================================================

# Chiave pubblica dell'Election Server.
# Serve per verificare la firma del TallyInput.
_election_public_key_cache = None

# Chiave privata del Tallying Server.
# Serve per decifrare i voti e firmare il risultato finale.
_tally_private_key_cache = None


# ============================================================
# Utility JSON
# ============================================================

def save_json_file(path: Path, data) -> None:

    # Salva dati in formato JSON.

    # Se la cartella non esiste, viene creata automaticamente.

    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


# ============================================================
# Utility temporali
# ============================================================

def current_timestamp() -> str:

    # Restituisce il timestamp corrente in UTC.

    return datetime.now(timezone.utc).isoformat()


# ============================================================
# Caricamento chiavi
# ============================================================

def get_election_public_key():

    # Carica la chiave pubblica dell'Election Server.

    # Questa chiave serve per verificare che il TallyInput sia stato
    # prodotto dall'Election Server e non sia stato alterato.

    global _election_public_key_cache

    if _election_public_key_cache is not None:
        return _election_public_key_cache

    _election_public_key_cache = load_public_key(ELECTION_PUBLIC_KEY_PATH)

    return _election_public_key_cache


def get_tally_private_key():

    # Carica la chiave privata del Tallying Server.

    # L'utente ha al massimo 3 tentativi per inserire la passphrase corretta.
    # Se la passphrase è errata per 3 volte, il server non viene avviato.

    global _tally_private_key_cache

    if _tally_private_key_cache is not None:
        return _tally_private_key_cache

    max_attempts = 3

    for attempt in range(1, max_attempts + 1):
        passphrase = getpass(
            f"Inserisci passphrase della chiave privata tally_private.pem "
            f"(tentativo {attempt}/{max_attempts}): "
        )

        try:
            _tally_private_key_cache = load_private_key(
                TALLY_PRIVATE_KEY_PATH,
                passphrase=passphrase,
            )

            print("Chiave privata tally caricata correttamente.")
            return _tally_private_key_cache

        except ValueError:
            remaining_attempts = max_attempts - attempt

            if remaining_attempts > 0:
                print(
                    f"Passphrase errata. Tentativi rimanenti: {remaining_attempts}."
                )
            else:
                print(
                    "Passphrase errata per 3 volte. "
                    "Avvio del Tallying Server annullato."
                )
                raise SystemExit(1)


# ============================================================
# Verifica TallyInput
# ============================================================

def validate_tally_input(tally_input: Dict[str, Any]) -> None:

    # Verifica la correttezza formale del TallyInput.

    # Controlli:
    # - presenza dei campi obbligatori;
    # - election_id corretto;
    # - active_ballots deve essere una lista;
    # - firma dell'Election Server valida.

    required_fields = [
        "election_id",
        "active_ballots",
        "timestamp",
        "signature_election",
    ]

    for field in required_fields:
        if field not in tally_input:
            raise ValueError(f"Campo mancante nel TallyInput: {field}")

    if tally_input["election_id"] != ELECTION_ID:
        raise PermissionError("TallyInput non valido per questa elezione.")

    if not isinstance(tally_input["active_ballots"], list):
        raise ValueError("Il campo active_ballots deve essere una lista.")

    # La firma dell'Election Server è stata calcolata sui dati principali
    # senza includere signature_election.
    signed_payload = {
        "election_id": tally_input["election_id"],
        "active_ballots": tally_input["active_ballots"],
        "timestamp": tally_input["timestamp"],
    }

    election_public_key = get_election_public_key()

    signature_valid = verify_signature(
        election_public_key,
        signed_payload,
        tally_input["signature_election"],
    )

    if not signature_valid:
        raise PermissionError("Firma dell'Election Server non valida.")


# ============================================================
# Conteggio dei voti
# ============================================================

def count_votes(active_ballots: List[Dict[str, Any]]) -> Dict[int, int]:

    # Decifra le schede finali valide e conta i voti.

    # Restituisce un dizionario:
    # {
    #    1: voti candidato 1,
    #    2: voti candidato 2,
    #    3: voti candidato 3
    # }

    tally_private_key = get_tally_private_key()

    results = {
        1: 0,
        2: 0,
        3: 0,
    }

    for encrypted_ballot in active_ballots:
        # Decifra la scheda usando la chiave privata del Tallying Server.
        ballot = decrypt_ballot(encrypted_ballot, tally_private_key)

        candidate_id = ballot.get("candidate_id")
        ballot_election_id = ballot.get("election_id")

        if ballot_election_id != ELECTION_ID:
            raise PermissionError("Scheda non valida per questa elezione.")

        if candidate_id not in CANDIDATES:
            raise ValueError(f"Candidato non valido: {candidate_id}")

        results[candidate_id] += 1

    return results


def sign_tally_result(result_payload: Dict[str, Any]) -> str:

    # Firma digitalmente il risultato finale.

    # La firma viene prodotta con la chiave privata del Tallying Server.

    tally_private_key = get_tally_private_key()

    return sign_data(tally_private_key, result_payload)


def build_signed_tally_result(vote_counts: Dict[int, int]) -> Dict[str, Any]:

    # Costruisce il risultato finale e lo firma.

    # Per evitare incoerenze, la firma viene calcolata sugli stessi campi
    # che verranno poi pubblicati nel TallyResult, esclusa signature_tally.

    timestamp = current_timestamp()

    result_payload = {
        "election_id": ELECTION_ID,
        "candidate_1_votes": vote_counts[1],
        "candidate_2_votes": vote_counts[2],
        "candidate_3_votes": vote_counts[3],
        "total_valid_votes": vote_counts[1] + vote_counts[2] + vote_counts[3],
        "timestamp": timestamp,
    }

    signature_tally = sign_tally_result(result_payload)

    # Usiamo create_tally_result per restare coerenti con models.py.
    tally_result = create_tally_result(
        candidate_1_votes=vote_counts[1],
        candidate_2_votes=vote_counts[2],
        candidate_3_votes=vote_counts[3],
        signature_tally=signature_tally,
    )

    # create_tally_result genera un nuovo timestamp.
    # Lo sostituiamo con quello effettivamente firmato.
    tally_result["timestamp"] = timestamp

    return tally_result


# ============================================================
# Endpoint Flask
# ============================================================

@app.route("/health", methods=["GET"])
def health():

    # Endpoint di test per verificare che il server sia attivo.

    # Esempio:
    # curl http://127.0.0.1:5003/health

    return jsonify(
        {
            "status": "ok",
            "server": "tallying_server",
        }
    ), 200


@app.route("/tally", methods=["POST"])
def tally():

    # Endpoint che riceve il TallyInput ed esegue lo scrutinio.

    # Input JSON atteso:
    # {
    #    "election_id": "...",
    #    "active_ballots": [...],
    #    "timestamp": "...",
    #    "signature_election": "..."
    # }

    # Output:
    # {
    #    "message": "Scrutinio completato.",
    #    "tally_result": {...}
    # }


    tally_input = request.get_json(silent=True)

    if not tally_input:
        return jsonify({"error": "Payload vuoto o JSON non valido."}), 400

    try:

        #inizio conteggio Latenza Scrutinio

        start_tally = time.perf_counter()

        validate_tally_input(tally_input)

        active_ballots = tally_input["active_ballots"]

        vote_counts = count_votes(active_ballots)

        tally_result = build_signed_tally_result(vote_counts)

        save_json_file(TALLY_RESULT_FILE, tally_result)

        end_tally = time.perf_counter()
        latenza_scrutinio_ms = (end_tally - start_tally) * 1000
        print(f"\n>>> [BENCHMARK] Latenza di Scrutinio e Audit: {latenza_scrutinio_ms:.2f} ms <<<\n")

        #fine conteggio Latenza di Scrutinio

        return jsonify(
            {
                "message": "Scrutinio completato.",
                "tally_result": tally_result,
            }
        ), 200

    except PermissionError as error:
        return jsonify({"error": str(error)}), 403

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    except Exception as error:
        return jsonify({"error": f"Errore interno: {str(error)}"}), 500


# ============================================================
# Avvio server
# ============================================================

if __name__ == "__main__":

    # Avvio del server Flask.

    # Comando:
    # python3 tallying_server.py

    # Server disponibile su:
    # http://127.0.0.1:5003

    print("Caricamento chiave pubblica election all'avvio del server...")
    get_election_public_key()
    print("Chiave pubblica election caricata correttamente.")

    print("Caricamento chiave privata tally all'avvio del server...")
    get_tally_private_key()

    app.run(
        host="127.0.0.1",
        port=5003,
        debug=True,
        use_reloader=False,
    )
