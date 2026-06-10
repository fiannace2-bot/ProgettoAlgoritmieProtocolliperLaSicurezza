"""
tamper_votes.py

Script dimostrativo per simulare una manipolazione del database dei voti.

Dopo l'esecuzione della demo, votes.json contiene normalmente:
- un voto replaced;
- un voto active.

Questo script modifica artificialmente i voti replaced rendendoli active.
In questo modo viola la regola del revoting, secondo cui per ogni token/pseudonym
deve esistere al massimo un solo voto active.

L'Audit Module dovrebbe rilevare:
- più voti active per lo stesso pseudonym;
- incoerenza tra votes.json e bulletin_board.json;
- possibile incoerenza tra numero di voti active e risultato finale.
"""

import json

from config import VOTES_FILE


def main() -> None:
    """
    Modifica artificialmente votes.json per violare la regola del revoting.
    """

    with open(VOTES_FILE, "r", encoding="utf-8") as file:
        votes = json.load(file)

    if not votes:
        print("Nessun voto presente. Esegui prima demo_client.py.")
        return

    changed = 0

    for vote in votes:
        if vote.get("status") == "replaced":
            vote["status"] = "active"
            changed += 1

    if changed == 0:
        print("Nessun voto replaced trovato da manipolare.")
        print("Esegui prima una demo con revoting.")
        return

    with open(VOTES_FILE, "w", encoding="utf-8") as file:
        json.dump(votes, file, indent=4)

    print("Manipolazione simulata di votes.json completata.")
    print(f"Voti replaced trasformati in active: {changed}")
    print("Ora esegui: python3 audit.py")


if __name__ == "__main__":
    main()
