"""
demo_client.py

Script dimostrativo end-to-end del prototipo di voto elettronico.

Questo file simula il comportamento di un votante e mostra l'intero flusso:
1. autenticazione dello studente;
2. emissione del token firmato revotable;
3. primo voto;
4. revoting;
5. chiusura dell'elezione;
6. scrutinio;
7. audit finale.

NOTA:
Questo file non implementa direttamente crittografia, tally o audit.
Si limita a chiamare le funzioni definite negli altri moduli del progetto.
"""

import json
from pathlib import Path

from config import (
    DATA_DIR,
    AUTHORIZED_STUDENTS_FILE,
    VOTES_FILE,
    BULLETIN_BOARD_FILE,
    ELECTION_LOG_FILE,
    TALLY_RESULT_FILE,
    TALLY_PUBLIC_KEY_PATH,
)

from models import (
    create_ballot,
    create_vote_message,
)

from crypto_utils import (
    load_public_key,
    encrypt_ballot,
)

from auth_registration_server import authenticate_and_issue_token
from election_server import submit_vote, close_election
from tallying_server import run_tally
from audit import run_audit


def initialize_demo_data() -> None:
    """
    Inizializza i file dati della demo.

    Questa funzione serve per avere una demo pulita ogni volta che viene eseguita.
    Crea la cartella data/ se non esiste e prepara alcuni file JSON vuoti.

    La lista authorized_students.json viene creata con alcuni studenti di esempio.
    """

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    authorized_students = [
        {
            "student_id": "s001",
            "credentials": "password123",
            "eligible": True
        },
        {
            "student_id": "s002",
            "credentials": "password456",
            "eligible": True
        },
        {
            "student_id": "s003",
            "credentials": "password789",
            "eligible": False
        }
    ]

    with open(AUTHORIZED_STUDENTS_FILE, "w", encoding="utf-8") as file:
        json.dump(authorized_students, file, indent=4)

    # File che verranno riempiti durante l'esecuzione del protocollo.
    empty_files = [
        VOTES_FILE,
        BULLETIN_BOARD_FILE,
        ELECTION_LOG_FILE,
    ]

    for path in empty_files:
        with open(path, "w", encoding="utf-8") as file:
            json.dump([], file, indent=4)

    # Il risultato finale viene inizializzato come oggetto vuoto.
    with open(TALLY_RESULT_FILE, "w", encoding="utf-8") as file:
        json.dump({}, file, indent=4)


def print_section(title: str) -> None:
    """
    Stampa un titolo di sezione per rendere più leggibile l'output della demo.
    """

    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)


def main() -> None:
    """
    Esegue la demo completa del protocollo.
    """

    print_section("DEMO PROTOTIPO DI VOTAZIONE ELETTRONICA UNIVERSITARIA")

    # ------------------------------------------------------------
    # 0. Inizializzazione dei file dati
    # ------------------------------------------------------------

    print("[0] Inizializzazione dei dati della demo...")
    initialize_demo_data()
    print("File dati inizializzati correttamente.")

    # ------------------------------------------------------------
    # 1. Autenticazione dello studente
    # ------------------------------------------------------------

    print_section("[1] Autenticazione dello studente")

    student_id = "s001"
    credentials = "password123"

    print(f"Studente: {student_id}")
    print("Invio credenziali all'Authentication & Registration Server...")

    signed_token = authenticate_and_issue_token(student_id, credentials)

    print("Token firmato ricevuto correttamente.")
    print("Il token consente il revoting durante la finestra elettorale.")

    # ------------------------------------------------------------
    # 2. Caricamento della chiave pubblica del Tallying Server
    # ------------------------------------------------------------

    print_section("[2] Caricamento della chiave pubblica del Tallying Server")

    tally_public_key = load_public_key(TALLY_PUBLIC_KEY_PATH)

    print("Chiave pubblica del Tallying Server caricata correttamente.")
    print("Questa chiave verrà usata per cifrare le schede.")

    # ------------------------------------------------------------
    # 3. Primo voto
    # ------------------------------------------------------------

    print_section("[3] Primo voto")

    first_candidate = 1

    print(f"Il votante seleziona il candidato {first_candidate}.")

    # Il client crea la scheda in chiaro.
    ballot_1 = create_ballot(candidate_id=first_candidate)

    # Il client cifra la scheda usando cifratura ibrida:
    # AES-GCM per la scheda e RSA-OAEP per la chiave simmetrica.
    encrypted_ballot_1 = encrypt_ballot(ballot_1, tally_public_key)

    # Il client costruisce il messaggio di voto.
    vote_message_1 = create_vote_message(
        signed_token=signed_token,
        encrypted_ballot=encrypted_ballot_1,
    )

    # Il messaggio viene inviato all'Election Server.
    receipt_1 = submit_vote(vote_message_1)

    print("Primo voto inviato correttamente.")
    print(f"Receipt ricevuta: {receipt_1['receipt_id']}")
    print(f"Stato receipt: {receipt_1['status']}")

    # ------------------------------------------------------------
    # 4. Revoting
    # ------------------------------------------------------------

    print_section("[4] Revoting")

    second_candidate = 2

    print(f"Il votante cambia preferenza e seleziona il candidato {second_candidate}.")

    # Il votante crea una nuova scheda.
    ballot_2 = create_ballot(candidate_id=second_candidate)

    # Anche la nuova scheda viene cifrata con cifratura ibrida.
    encrypted_ballot_2 = encrypt_ballot(ballot_2, tally_public_key)

    # Il votante usa lo stesso token revotable.
    vote_message_2 = create_vote_message(
        signed_token=signed_token,
        encrypted_ballot=encrypted_ballot_2,
    )

    # L'Election Server deve marcare il voto precedente come replaced
    # e il nuovo voto come active.
    receipt_2 = submit_vote(vote_message_2)

    print("Revoting completato correttamente.")
    print(f"Nuova receipt ricevuta: {receipt_2['receipt_id']}")
    print(f"Stato nuova receipt: {receipt_2['status']}")
    print("Il voto precedente dovrebbe ora risultare replaced.")

    # ------------------------------------------------------------
    # 5. Chiusura dell'elezione
    # ------------------------------------------------------------

    print_section("[5] Chiusura dell'elezione")

    print("L'Election Server seleziona solo le schede active.")
    print("Poi crea e firma il TallyInput da inviare al Tallying Server.")

    tally_input = close_election()

    print("TallyInput creato correttamente.")
    print("Il TallyInput contiene solo i voti finali validi.")

    # ------------------------------------------------------------
    # 6. Scrutinio
    # ------------------------------------------------------------

    print_section("[6] Scrutinio")

    print("Il Tallying Server verifica la firma dell'Election Server.")
    print("Poi decifra le schede active e calcola il risultato.")

    tally_result = run_tally(tally_input)

    print("Scrutinio completato.")
    print("Risultato finale:")

    print(f"  Candidato 1: {tally_result['candidate_1_votes']}")
    print(f"  Candidato 2: {tally_result['candidate_2_votes']}")
    print(f"  Candidato 3: {tally_result['candidate_3_votes']}")
    print(f"  Totale voti validi: {tally_result['total_valid_votes']}")

    # ------------------------------------------------------------
    # 7. Audit finale
    # ------------------------------------------------------------

    print_section("[7] Audit finale")

    print("L'Audit Module verifica coerenza tra:")
    print("- voti registrati;")
    print("- receipt pubblicate sulla Bulletin Board;")
    print("- voti active/replaced;")
    print("- risultato firmato dal Tallying Server.")

    audit_ok = run_audit()

    if audit_ok:
        print("AUDIT PASSED: nessuna anomalia rilevata.")
    else:
        print("AUDIT FAILED: sono state rilevate anomalie.")

    print_section("DEMO COMPLETATA")


if __name__ == "__main__":
    main()
