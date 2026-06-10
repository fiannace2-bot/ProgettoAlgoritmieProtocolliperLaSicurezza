"""
tamper_tally_result.py

Script dimostrativo per simulare una manipolazione del risultato finale.

Dopo che il Tallying Server ha prodotto data/tally_result.json,
questo script modifica artificialmente il numero di voti del candidato 1.

Lo scopo è mostrare che l'Audit Module può rilevare un'incoerenza
tra la somma dei voti dei candidati e total_valid_votes.
"""

import json

from config import TALLY_RESULT_FILE


def main() -> None:
    """
    Modifica artificialmente il risultato finale dell'elezione.
    """

    with open(TALLY_RESULT_FILE, "r", encoding="utf-8") as file:
        tally_result = json.load(file)

    if not tally_result:
        print("Risultato finale assente. Esegui prima demo_client.py.")
        return

    old_candidate_1_votes = tally_result.get("candidate_1_votes", 0)

    # Manipolazione: aumentiamo arbitrariamente i voti del candidato 1
    # senza modificare total_valid_votes.
    # Questo deve rendere il risultato incoerente.
    tally_result["candidate_1_votes"] = old_candidate_1_votes + 1

    with open(TALLY_RESULT_FILE, "w", encoding="utf-8") as file:
        json.dump(tally_result, file, indent=4)

    print("Manipolazione simulata del risultato finale completata.")
    print(
        f"candidate_1_votes modificato: "
        f"{old_candidate_1_votes} -> {tally_result['candidate_1_votes']}"
    )
    print("Ora esegui: python3 audit.py")


if __name__ == "__main__":
    main()
