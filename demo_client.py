"""
demo_client.py

Client dimostrativo del prototipo di votazione elettronica.

Questo script simula il comportamento di un votante e comunica con i server Flask
tramite richieste HTTP.

Server coinvolti:
- Authentication & Registration Server: http://127.0.0.1:5001
- Election Server: http://127.0.0.1:5002
- Tallying Server: http://127.0.0.1:5003

Flusso dimostrato:
1. controllo dei server attivi;
2. autenticazione dello studente;
3. ricezione del token firmato revotable;
4. primo voto;
5. revoting;
6. consultazione Bulletin Board;
7. chiusura elezione e creazione TallyInput;
8. invio del TallyInput al Tallying Server;
9. scrutinio e risultato finale firmato;
10. audit finale del processo elettorale.

Nota:
Questo file NON sovrascrive authorized_students.json.
La lista degli studenti autorizzati deve essere già presente in data/authorized_students.json.
"""

import json
import requests
import time

from measurejson import measure
from audit import run_audit

from config import (
    DATA_DIR,
    AUTHORIZED_STUDENTS_FILE,
    VOTES_FILE,
    BULLETIN_BOARD_FILE,
    ELECTION_LOG_FILE,
    TALLY_RESULT_FILE,
    TALLY_PUBLIC_KEY_PATH,
)

from models import create_ballot, create_vote_message
from crypto_utils import load_public_key, encrypt_ballot


# ============================================================
# URL dei server Flask
# ============================================================

AUTH_SERVER_URL = "http://127.0.0.1:5001"
ELECTION_SERVER_URL = "http://127.0.0.1:5002"
TALLYING_SERVER_URL = "http://127.0.0.1:5003"


# ============================================================
# Inizializzazione dati demo
# ============================================================

def initialize_demo_data() -> None:

    # Inizializza solo i file generati durante la demo.

    # IMPORTANTE:
    # Questo metodo non modifica authorized_students.json, perché quel file
    # rappresenta la lista ufficiale degli studenti autorizzati.

    # Vengono invece svuotati:
    # - issued_tokens.json;
    # - votes.json;
    # - bulletin_board.json;
    # - election_log.json;
    # - tally_result.json.

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    if not AUTHORIZED_STUDENTS_FILE.exists():
        raise FileNotFoundError(
            f"File {AUTHORIZED_STUDENTS_FILE} mancante. "
            "Crea prima data/authorized_students.json con la lista degli studenti autorizzati."
        )

    # File gestiti dall'Election Server.
    for path in [VOTES_FILE, BULLETIN_BOARD_FILE, ELECTION_LOG_FILE]:
        with open(path, "w", encoding="utf-8") as file:
            json.dump([], file, indent=4)

    # File del risultato finale prodotto dal Tallying Server.
    with open(TALLY_RESULT_FILE, "w", encoding="utf-8") as file:
        json.dump({}, file, indent=4)

    # Stato interno dell'Authentication & Registration Server.
    # Serve a evitare che token già emessi in demo precedenti vengano riutilizzati.
    issued_tokens_file = DATA_DIR / "issued_tokens.json"

    with open(issued_tokens_file, "w", encoding="utf-8") as file:
        json.dump({}, file, indent=4)


# ============================================================
# Funzioni HTTP di supporto
# ============================================================

def print_section(title: str) -> None:

    # Stampa un titolo di sezione per rendere leggibile l'output.

    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)


def check_server_health(url: str, name: str) -> None:

    # Controlla che un server Flask sia attivo.

    try:
        response = requests.get(f"{url}/health", timeout=5)
        response.raise_for_status()
        print(f"{name}: attivo.")

    except requests.exceptions.RequestException:
        raise RuntimeError(
            f"{name} non raggiungibile. Avvia il server prima di eseguire la demo."
        )


def authenticate_student(student_id: str, credentials: str) -> dict:

    # Richiede un token firmato all'Authentication & Registration Server.

    payload = {
        "student_id": student_id,
        "credentials": credentials,
    }

    response = requests.post(
        f"{AUTH_SERVER_URL}/authenticate",
        json=payload,
        timeout=15,
    )

    if response.status_code != 200:
        raise RuntimeError(f"Errore autenticazione: {response.text}")

    return response.json()["signed_token"]


def test_ineligible_student() -> None:

    # Test negativo: prova ad autenticare uno studente non idoneo.

    # Il risultato atteso è un rifiuto da parte dell'Authentication & Registration Server.
    # Questo dimostra che il requisito di eligibility viene rispettato nel prototipo.

    payload = {
        "student_id": "s028",
        "credentials": "password028",
    }

    response = requests.post(
        f"{AUTH_SERVER_URL}/authenticate",
        json=payload,
        timeout=15,
    )

    if response.status_code == 403:
        print("Test superato: studente non idoneo rifiutato correttamente.")
        print(f"Risposta server: {response.json()['error']}")

    else:
        print("Test fallito: lo studente non idoneo non è stato rifiutato.")
        print(f"Status code ricevuto: {response.status_code}")
        print(f"Risposta server: {response.text}")

def cast_vote(signed_token: dict, candidate_id: int, tally_public_key) -> dict:

    # Crea una scheda, la cifra e la invia all'Election Server.

    # Restituisce la receipt generata dall'Election Server.

    # Creazione della scheda in chiaro.
    ballot = create_ballot(candidate_id=candidate_id)

    # Cifratura ibrida della scheda:
    # AES-GCM per il voto, RSA-OAEP per la chiave simmetrica.
    encrypted_ballot = encrypt_ballot(ballot, tally_public_key)

    # Creazione del VoteMessage.
    vote_message = create_vote_message(
        signed_token=signed_token,
        encrypted_ballot=encrypted_ballot,
    )

    # modifica per misura json (francesca)

    measure(vote_message, "Vote Message")

    # Invio del voto all'Election Server.
    response = requests.post(
        f"{ELECTION_SERVER_URL}/cast_vote",
        json=vote_message,
        timeout=15,
    )

    if response.status_code != 200:
        raise RuntimeError(f"Errore invio voto: {response.text}")

    return response.json()["receipt"]


def get_bulletin_board() -> list:

    # Scarica il contenuto della Bulletin Board dall'Election Server.

    response = requests.get(
        f"{ELECTION_SERVER_URL}/bulletin_board",
        timeout=10,
    )

    response.raise_for_status()

    return response.json()


def get_votes_summary() -> dict:

    # Scarica un riepilogo dei voti dall'Election Server.

    response = requests.get(
        f"{ELECTION_SERVER_URL}/votes",
        timeout=10,
    )

    response.raise_for_status()

    return response.json()


def close_election() -> dict:

    # Chiede all'Election Server di chiudere l'elezione e creare il TallyInput.

    response = requests.post(
        f"{ELECTION_SERVER_URL}/close_election",
        json={},
        timeout=15,
    )

    if response.status_code != 200:
        raise RuntimeError(f"Errore chiusura elezione: {response.text}")

    return response.json()["tally_input"]


def run_tally(tally_input: dict) -> dict:

    # Invia il TallyInput al Tallying Server e riceve il risultato finale firmato.

    response = requests.post(
        f"{TALLYING_SERVER_URL}/tally",
        json=tally_input,
        timeout=20,
    )

    if response.status_code != 200:
        raise RuntimeError(f"Errore scrutinio: {response.text}")

    return response.json()["tally_result"]


# ============================================================
# Demo principale
# ============================================================

def main() -> None:

    # Esegue la demo end-to-end fino al risultato finale firmato
    # e all'audit del processo elettorale.


    print_section("DEMO PROTOTIPO DI VOTAZIONE ELETTRONICA")

    print("[0] Inizializzazione dati demo...")
    initialize_demo_data()
    print("Dati demo inizializzati.")
    print("La lista degli studenti autorizzati non è stata sovrascritta.")

    print_section("[1] Controllo server attivi")

    check_server_health(AUTH_SERVER_URL, "Authentication & Registration Server")
    check_server_health(ELECTION_SERVER_URL, "Election Server")
    check_server_health(TALLYING_SERVER_URL, "Tallying Server")


    print_section("[1.1] Test negativo: studente non idoneo")

    test_ineligible_student()

    print_section("[2] Autenticazione dello studente")

    # Studente usato nella demo.
    # Deve esistere in data/authorized_students.json ed essere eligible=true.
    student_id = "s001"
    credentials = "password001"

    print(f"Studente: {student_id}")
    signed_token = authenticate_student(student_id, credentials)

    measure(signed_token, "Token firmato")

    print("Token firmato revotable ricevuto.")
    print("Pseudonimo nel token:")
    print(signed_token["token"]["pseudonym"])

    print_section("[3] Caricamento chiave pubblica del Tallying Server")

    tally_public_key = load_public_key(TALLY_PUBLIC_KEY_PATH)
    print("Chiave pubblica del Tallying Server caricata.")

    print_section("[4] Primo voto")

    first_candidate = 1
    print(f"Il votante seleziona il candidato {first_candidate}.")

   #inizio conteggio per Latenza di Voto

    start_voto = time.perf_counter()

    receipt_1 = cast_vote(
        signed_token=signed_token,
        candidate_id=first_candidate,
        tally_public_key=tally_public_key,
    )

    end_voto = time.perf_counter()
    latenza_voto_ms = (end_voto - start_voto) * 1000
    print(f"\n>>> [BENCHMARK] Latenza di Voto: {latenza_voto_ms:.2f} ms <<<\n")

    #fine conteggio Latenza di Voto

    print("Primo voto registrato.")
    print(f"Receipt: {receipt_1['receipt_id']}")
    print(f"Stato: {receipt_1['status']}")

    print_section("[5] Revoting")

    second_candidate = 2
    print(f"Il votante cambia preferenza e seleziona il candidato {second_candidate}.")

    #inizio conteggio Latenza Revoting

    start_revote = time.perf_counter()

    receipt_2 = cast_vote(
        signed_token=signed_token,
        candidate_id=second_candidate,
        tally_public_key=tally_public_key,
    )

    end_revote = time.perf_counter()
    latenza_revote_ms = (end_revote - start_revote) * 1000
    print(f"\n>>> [BENCHMARK] Latenza di Revoting: {latenza_revote_ms:.2f} ms <<<\n")

    #fine conteggio Latenza Revoting

    print("Revoting completato.")
    print(f"Nuova receipt: {receipt_2['receipt_id']}")
    print(f"Stato nuova receipt: {receipt_2['status']}")

    print_section("[6] Riepilogo voti")

    votes_summary = get_votes_summary()
    print(json.dumps(votes_summary, indent=4))

    print_section("[7] Bulletin Board")

    bulletin_board = get_bulletin_board()
    print(json.dumps(bulletin_board, indent=4))

    print_section("[8] Chiusura elezione")

    tally_input = close_election()

    measure(tally_input,"TallyInput")

    print("TallyInput creato dall'Election Server.")
    print("Contiene solo le schede finali valide active.")
    print(json.dumps(tally_input, indent=4))

    print_section("[9] Scrutinio")

    tally_result = run_tally(tally_input)

    print("Scrutinio completato dal Tallying Server.")
    print("Risultato finale firmato:")
    print(json.dumps(tally_result, indent=4))

    print_section("[10] Audit finale")

    print("Avvio dell'Audit Module...")
    print("L'audit verifica la coerenza tra:")
    print("- voti registrati;")
    print("- receipt pubblicate sulla Bulletin Board;")
    print("- stati active/replaced;")
    print("- risultato finale firmato;")
    print("- log del processo elettorale.")

    audit_ok = run_audit()

    if audit_ok:
        print("Audit completato con successo: AUDIT PASSED.")
    else:
        print("Audit completato con anomalie: AUDIT FAILED.")

    print_section("DEMO COMPLETATA")

    print(
        "La demo ha completato autenticazione, voto, revoting, "
        "chiusura elezione, scrutinio, pubblicazione del risultato finale "
        "e audit del processo elettorale."
    )


if __name__ == "__main__":
    main()
