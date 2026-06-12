"""
auth_registration_server.py

Server Flask che simula l'Authentication & Registration Server.

Nel modello teorico del progetto, Registration e Authentication sono due
funzioni logiche distinte:
- Registration: verifica se lo studente è nella lista degli aventi diritto;
- Authentication: verifica le credenziali e rilascia il token di voto.

Nel prototipo, per ridurre la complessità, queste due funzioni sono accorpate
nello stesso server.

Funzioni principali:
- verifica credenziali dello studente;
- verifica idoneità al voto;
- genera uno pseudonimo;
- genera un token revotable;
- firma il token con la chiave privata auth;
- evita token multipli indipendenti per lo stesso studente.
"""

import json
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import Flask, jsonify, request

from config import (
    DATA_DIR,
    AUTHORIZED_STUDENTS_FILE,
    AUTH_PRIVATE_KEY_PATH,
    TOKEN_EXPIRATION_MINUTES,
    ELECTION_ID,
)

from models import create_token, create_signed_token
from crypto_utils import load_private_key, sign_data, hash_data


# ============================================================
# Inizializzazione Flask
# ============================================================

app = Flask(__name__)


# ============================================================
# File interni usati dal server
# ============================================================

# File in cui il server memorizza i token già emessi.
# Serve per evitare che lo stesso studente ottenga più token indipendenti.
ISSUED_TOKENS_FILE = DATA_DIR / "issued_tokens.json"


# Cache della chiave privata.
# Così la passphrase viene chiesta una sola volta mentre il server è attivo.
_auth_private_key_cache = None


# ============================================================
# Funzioni di utilità per leggere/scrivere JSON
# ============================================================

def load_json_file(path: Path, default_value):
    """
    Carica un file JSON.

    Se il file non esiste, restituisce un valore di default.
    """
    if not path.exists():
        return default_value

    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def save_json_file(path: Path, data) -> None:
    """
    Salva dati in formato JSON.

    Se la cartella non esiste, viene creata automaticamente.
    """
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


# ============================================================
# Gestione lista studenti autorizzati
# ============================================================

def load_authorized_students() -> List[Dict[str, Any]]:
    """
    Carica la lista degli studenti autorizzati al voto.

    Nel prototipo questo file simula la lista ufficiale fornita
    dall'università o dall'autorità elettorale.
    """
    return load_json_file(AUTHORIZED_STUDENTS_FILE, [])


def find_student(student_id: str) -> Optional[Dict[str, Any]]:
    """
    Cerca uno studente nella lista degli aventi diritto.

    Restituisce il record dello studente se viene trovato,
    altrimenti restituisce None.
    """
    students = load_authorized_students()

    for student in students:
        if student.get("student_id") == student_id:
            return student

    return None


def is_student_eligible(student: Dict[str, Any]) -> bool:
    """
    Verifica se lo studente è idoneo al voto.

    Nel prototipo l'idoneità è rappresentata dal campo booleano "eligible".
    """
    return bool(student.get("eligible", False))


def verify_credentials(student: Dict[str, Any], credentials: str) -> bool:
    """
    Verifica le credenziali dello studente.

    Nel prototipo le credenziali sono simulate nel file authorized_students.json.
    In un sistema reale, questa verifica sarebbe fatta tramite un sistema
    universitario di autenticazione.
    """
    return student.get("credentials") == credentials


# ============================================================
# Gestione token già emessi
# ============================================================

def load_issued_tokens() -> Dict[str, Dict[str, Any]]:
    """
    Carica i token già emessi.

    La chiave del dizionario è student_id.
    Il valore è il SignedToken associato allo studente.
    """
    return load_json_file(ISSUED_TOKENS_FILE, {})


def save_issued_tokens(tokens: Dict[str, Dict[str, Any]]) -> None:
    """
    Salva su file lo stato dei token già emessi.
    """
    save_json_file(ISSUED_TOKENS_FILE, tokens)


# ============================================================
# Gestione chiave privata auth
# ============================================================

def get_auth_private_key():
    """
    Carica la chiave privata dell'Authentication & Registration Server.

    L'utente ha al massimo 3 tentativi per inserire la passphrase corretta.
    Se la passphrase è errata per 3 volte, il server non viene avviato.
    """
    global _auth_private_key_cache

    if _auth_private_key_cache is not None:
        return _auth_private_key_cache

    max_attempts = 3

    for attempt in range(1, max_attempts + 1):
        passphrase = getpass(
            f"Inserisci passphrase della chiave privata auth_private.pem "
            f"(tentativo {attempt}/{max_attempts}): "
        )

        try:
            _auth_private_key_cache = load_private_key(
                AUTH_PRIVATE_KEY_PATH,
                passphrase=passphrase,
            )

            print("Chiave privata auth caricata correttamente.")
            return _auth_private_key_cache

        except ValueError:
            remaining_attempts = max_attempts - attempt

            if remaining_attempts > 0:
                print(
                    f"Passphrase errata. Tentativi rimanenti: {remaining_attempts}."
                )
            else:
                print(
                    "Passphrase errata per 3 volte. "
                    "Avvio dell'Authentication & Registration Server annullato."
                )
                raise SystemExit(1)


# ============================================================
# Creazione token
# ============================================================

def current_time() -> datetime:
    """
    Restituisce il tempo corrente in UTC.
    """
    return datetime.now(timezone.utc)


def create_pseudonym(student_id: str) -> str:
    """
    Crea uno pseudonimo per lo studente.

    Lo pseudonimo permette di evitare che l'Election Server riceva
    direttamente l'identità reale dello studente.

    Nel prototipo lo pseudonimo è ottenuto tramite hash di:
    - student_id;
    - election_id.

    Nota: nel modello reale si dovrebbe valutare attentamente questa scelta,
    perché chi possiede student_id ed election_id può ricalcolare lo pseudonimo.
    Per il prototipo didattico è sufficiente.
    """
    return hash_data(
        {
            "student_id": student_id,
            "election_id": ELECTION_ID,
        }
    )


def issue_signed_token(student_id: str) -> Dict[str, Any]:
    """
    Genera e firma un token revotable per uno studente.

    Il token contiene:
    - pseudonym;
    - election_id;
    - issue_time;
    - expiry_time;
    - nonce.

    La firma viene prodotta con la chiave privata auth.
    """
    issue_time = current_time()
    expiry_time = issue_time + timedelta(minutes=TOKEN_EXPIRATION_MINUTES)

    pseudonym = create_pseudonym(student_id)

    token = create_token(
        pseudonym=pseudonym,
        issue_time=issue_time.isoformat(),
        expiry_time=expiry_time.isoformat(),
    )

    auth_private_key = get_auth_private_key()

    signature_auth = sign_data(auth_private_key, token)

    signed_token = create_signed_token(
        token=token,
        signature_auth=signature_auth,
    )

    return signed_token


def authenticate_and_issue_token(student_id: str, credentials: str) -> Dict[str, Any]:
    """
    Funzione principale di autenticazione e rilascio token.

    Passaggi:
    1. verifica che lo studente sia presente nella lista ufficiale;
    2. verifica che lo studente sia idoneo al voto;
    3. verifica le credenziali;
    4. controlla se lo studente ha già ricevuto un token;
    5. se non esiste un token precedente, genera e firma un nuovo token.

    Coerentemente con il protocollo, lo stesso studente non deve ottenere
    token indipendenti multipli. Se un token è già stato emesso, viene
    restituito lo stesso token.
    """
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    student = find_student(student_id)

    if student is None:
        raise ValueError("Studente non presente nella lista degli aventi diritto.")

    if not is_student_eligible(student):
        raise PermissionError("Studente non idoneo al voto.")

    if not verify_credentials(student, credentials):
        raise PermissionError("Credenziali non valide.")

    issued_tokens = load_issued_tokens()

    if student_id in issued_tokens:
        print("Token già emesso per questo studente. Restituzione del token esistente.")
        return issued_tokens[student_id]

    signed_token = issue_signed_token(student_id)

    issued_tokens[student_id] = signed_token
    save_issued_tokens(issued_tokens)

    print("Autenticazione completata. Token firmato revotable emesso.")

    return signed_token


# ============================================================
# Endpoint Flask
# ============================================================

@app.route("/health", methods=["GET"])
def health():
    """
    Endpoint di test per verificare che il server sia attivo.

    Esempio:
    curl http://127.0.0.1:5001/health
    """
    return jsonify(
        {
            "status": "ok",
            "server": "auth_registration_server",
        }
    ), 200


@app.route("/authenticate", methods=["POST"])
def authenticate():
    """
    Endpoint per autenticare uno studente e ottenere un token firmato.

    Input JSON atteso:
    {
        "student_id": "s001",
        "credentials": "password123"
    }

    Output in caso positivo:
    {
        "message": "Autenticazione completata.",
        "signed_token": {...}
    }
    """
    data = request.get_json()

    if not data:
        return jsonify({"error": "Richiesta JSON mancante."}), 400

    student_id = data.get("student_id")
    credentials = data.get("credentials")

    if not student_id or not credentials:
        return jsonify(
            {"error": "student_id e credentials sono obbligatori."}
        ), 400

    try:
        signed_token = authenticate_and_issue_token(student_id, credentials)

        return jsonify(
            {
                "message": "Autenticazione completata.",
                "signed_token": signed_token,
            }
        ), 200

    except PermissionError as error:
        return jsonify({"error": str(error)}), 403

    except ValueError as error:
        return jsonify({"error": str(error)}), 404

    except Exception as error:
        return jsonify({"error": f"Errore interno: {str(error)}"}), 500


# ============================================================
# Avvio server
# ============================================================

if __name__ == "__main__":
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    print("Caricamento chiave privata auth all'avvio del server...")
    get_auth_private_key()
    print("Chiave privata auth caricata correttamente.")

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=True,
        use_reloader=False,
    )
