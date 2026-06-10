"""
tamper_token.py

Script dimostrativo per simulare un token alterato.

Il test:
1. richiede un token valido all'Authentication & Registration Server;
2. modifica artificialmente il campo pseudonym del token;
3. crea una scheda cifrata valida;
4. invia il VoteMessage alterato all'Election Server.

Risultato atteso:
l'Election Server deve rifiutare il voto perché la firma del token
non è più valida.
"""

import json
import requests

from config import TALLY_PUBLIC_KEY_PATH
from models import create_ballot, create_vote_message
from crypto_utils import load_public_key, encrypt_ballot


AUTH_SERVER_URL = "http://127.0.0.1:5001"
ELECTION_SERVER_URL = "http://127.0.0.1:5002"


def authenticate_student(student_id: str, credentials: str) -> dict:
    """
    Richiede un token valido all'Authentication & Registration Server.
    """

    response = requests.post(
        f"{AUTH_SERVER_URL}/authenticate",
        json={
            "student_id": student_id,
            "credentials": credentials,
        },
        timeout=15,
    )

    if response.status_code != 200:
        raise RuntimeError(f"Errore autenticazione: {response.text}")

    return response.json()["signed_token"]


def main() -> None:
    """
    Esegue il test del token alterato.
    """

    print("========================================")
    print(" TEST TOKEN ALTERATO")
    print("========================================")

    # Studente valido presente in authorized_students.json.
    student_id = "s001"
    credentials = "password001"

    print("[1] Richiesta token valido...")
    signed_token = authenticate_student(student_id, credentials)

    print("Token valido ricevuto.")
    print("Pseudonym originale:")
    print(signed_token["token"]["pseudonym"])

    # ------------------------------------------------------------
    # Manipolazione del token
    # ------------------------------------------------------------

    print("\n[2] Manipolazione del token...")

    tampered_signed_token = json.loads(json.dumps(signed_token))

    # Modifichiamo il contenuto del token.
    # La firma signature_auth rimane quella originale, quindi non sarà più valida.
    tampered_signed_token["token"]["pseudonym"] = (
        tampered_signed_token["token"]["pseudonym"] + "_ALTERED"
    )

    print("Pseudonym alterato:")
    print(tampered_signed_token["token"]["pseudonym"])

    # ------------------------------------------------------------
    # Creazione voto cifrato valido
    # ------------------------------------------------------------

    print("\n[3] Creazione scheda cifrata...")

    tally_public_key = load_public_key(TALLY_PUBLIC_KEY_PATH)

    ballot = create_ballot(candidate_id=1)
    encrypted_ballot = encrypt_ballot(ballot, tally_public_key)

    vote_message = create_vote_message(
        signed_token=tampered_signed_token,
        encrypted_ballot=encrypted_ballot,
    )

    # ------------------------------------------------------------
    # Invio all'Election Server
    # ------------------------------------------------------------

    print("\n[4] Invio del voto con token alterato all'Election Server...")

    response = requests.post(
        f"{ELECTION_SERVER_URL}/cast_vote",
        json=vote_message,
        timeout=15,
    )

    print(f"Status code ricevuto: {response.status_code}")
    print("Risposta Election Server:")
    print(response.text)

    if response.status_code == 403:
        print("\nTEST SUPERATO: il voto è stato rifiutato correttamente.")
        print("La firma del token non è più valida dopo la manipolazione.")
    else:
        print("\nTEST FALLITO: il voto alterato non è stato rifiutato come previsto.")


if __name__ == "__main__":
    main()
