"""
tamper_bulletin_board.py

Script dimostrativo per simulare una manipolazione della Bulletin Board.

Modifica artificialmente lo stato di una receipt pubblicata.
Serve a mostrare che l'Audit Module può rilevare incoerenze tra
votes.json e bulletin_board.json.
"""

import json

from config import BULLETIN_BOARD_FILE


def main() -> None:

    # Esegue la manipolazione forzata della prima receipt presente sulla Bulletin Board.
    # Inverte lo stato del voto ('active' <-> 'replaced') per simulare un tentativo
    # di alterazione fraudolenta dello storico dei voti o del ciclo di revoting.

    with open(BULLETIN_BOARD_FILE, "r", encoding="utf-8") as file:
        bulletin_board = json.load(file)

    if not bulletin_board:
        print("Bulletin Board vuota. Esegui prima demo_client.py.")
        return

    # Manipoliamo la prima receipt.
    original_status = bulletin_board[0]["status"]

    if original_status == "active":
        bulletin_board[0]["status"] = "replaced"
    else:
        bulletin_board[0]["status"] = "active"

    with open(BULLETIN_BOARD_FILE, "w", encoding="utf-8") as file:
        json.dump(bulletin_board, file, indent=4)

    print("Manipolazione simulata della Bulletin Board completata.")
    print(
        f"Receipt {bulletin_board[0]['receipt_id']} modificata: "
        f"{original_status} -> {bulletin_board[0]['status']}"
    )
    print("Ora esegui: python3 audit.py")


if __name__ == "__main__":
    main()
