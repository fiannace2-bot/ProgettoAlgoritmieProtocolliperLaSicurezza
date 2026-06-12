"""
replay_attack.py

Script dimostrativo per simulare un replay attack.

Il test:
1. autentica uno studente valido presso l'Authentication & Registration Server;
2. riceve un token firmato revotable;
3. crea una scheda cifrata valida;
4. costruisce un VoteMessage valido;
5. invia il VoteMessage una prima volta all'Election Server;
6. reinvia lo stesso identico VoteMessage una seconda volta.

Risultato atteso:
- il primo invio viene accettato;
- il secondo invio viene rifiutato perché il nonce del messaggio è già stato usato.

Questo dimostra il ruolo dei nonce nella mitigazione dei replay attack.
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
    Esegue il test di replay attack.
    """

    print("========================================")
    print(" TEST REPLAY ATTACK")
    print("========================================")

    student_id = "s001"
    credentials = "password001"

    print("[1] Richiesta token valido...")
    signed_token = authenticate_student(student_id, credentials)

    print("Token valido ricevuto.")
    print("Pseudonym:")
    print(signed_token["token"]["pseudonym"])

    print("\n[2] Creazione scheda cifrata...")

    tally_public_key = load_public_key(TALLY_PUBLIC_KEY_PATH)

    ballot = create_ballot(candidate_id=1)
    encrypted_ballot = encrypt_ballot(ballot, tally_public_key)

    vote_message = create_vote_message(
        signed_token=signed_token,
        encrypted_ballot=encrypted_ballot,
    )

    print("VoteMessage creato.")
    print("Nonce del VoteMessage:")
    print(vote_message["nonce"])

    print("\n[3] Primo invio del VoteMessage all'Election Server...")

    first_response = requests.post(
        f"{ELECTION_SERVER_URL}/cast_vote",
        json=vote_message,
        timeout=15,
    )

    print(f"Status code primo invio: {first_response.status_code}")
    print("Risposta primo invio:")
    print(first_response.text)

    print("\n[4] Replay: reinvio dello stesso identico VoteMessage...")

    second_response = requests.post(
        f"{ELECTION_SERVER_URL}/cast_vote",
        json=vote_message,
        timeout=15,
    )

    print(f"Status code secondo invio: {second_response.status_code}")
    print("Risposta secondo invio:")
    print(second_response.text)

    if first_response.status_code == 200 and second_response.status_code == 403:
        print("\nTEST SUPERATO: replay attack rilevato e rifiutato correttamente.")
    else:
        print("\nTEST FALLITO: comportamento inatteso.")
        print("Atteso: primo invio 200, secondo invio 403.")


if __name__ == "__main__":
    main()
