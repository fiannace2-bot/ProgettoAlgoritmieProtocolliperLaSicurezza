"""
audit.py

Modulo di audit del prototipo di votazione elettronica.

Nel modello concettuale l'Audit Server è una componente indipendente.
Nel prototipo viene realizzato come modulo/script offline che legge i file JSON
prodotti dagli altri componenti.

L'audit verifica la coerenza tra:
- voti registrati dall'Election Server;
- receipt pubblicate sulla Bulletin Board;
- stati active/replaced usati per il revoting;
- risultato finale prodotto dal Tallying Server.

Nota importante:
L'Audit Module non decifra i voti e non conosce la preferenza espressa.
Il suo compito è verificare la coerenza delle evidenze disponibili.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

from config import (
    VOTES_FILE,
    BULLETIN_BOARD_FILE,
    ELECTION_LOG_FILE,
    TALLY_RESULT_FILE,
    VOTE_STATUS_ACTIVE,
    VOTE_STATUS_REPLACED,
)


class AuditModule:
    """
    Classe che implementa i controlli di audit.
    """

    def __init__(self):
        self.audit_passed = True

    def log_success(self, message: str) -> None:
        """
        Stampa un messaggio di controllo superato.
        """
        print(f"[OK] {message}")

    def log_failure(self, message: str) -> None:
        """
        Stampa un messaggio di controllo fallito.
        """
        print(f"[FAIL] {message}")
        self.audit_passed = False

    def load_json_file(self, path: Path, default_value):
        """
        Carica un file JSON.

        Se il file non esiste, restituisce default_value.
        """
        if not path.exists():
            self.log_failure(f"File mancante: {path}")
            return default_value

        try:
            with open(path, "r", encoding="utf-8") as file:
                return json.load(file)

        except json.JSONDecodeError:
            self.log_failure(f"File JSON non valido: {path}")
            return default_value

    def load_data(self):
        """
        Carica tutti i dati necessari all'audit.
        """
        votes = self.load_json_file(VOTES_FILE, [])
        bulletin_board = self.load_json_file(BULLETIN_BOARD_FILE, [])
        logs = self.load_json_file(ELECTION_LOG_FILE, [])
        tally_result = self.load_json_file(TALLY_RESULT_FILE, {})

        return votes, bulletin_board, logs, tally_result

    def audit_receipts_match_votes(
        self,
        votes: List[Dict[str, Any]],
        bulletin_board: List[Dict[str, Any]],
    ) -> None:
        """
        Verifica che ogni voto registrato abbia una receipt pubblicata
        sulla Bulletin Board.
        """
        print("\n--- Controllo receipt e voti registrati ---")

        receipt_ids_on_board = {
            receipt.get("receipt_id")
            for receipt in bulletin_board
        }

        for vote in votes:
            receipt_id = vote.get("receipt_id")

            if receipt_id not in receipt_ids_on_board:
                self.log_failure(
                    f"Receipt mancante sulla Bulletin Board: {receipt_id}"
                )
            else:
                self.log_success(
                    f"Receipt {receipt_id} presente sulla Bulletin Board."
                )

    def audit_receipt_status_consistency(
        self,
        votes: List[Dict[str, Any]],
        bulletin_board: List[Dict[str, Any]],
    ) -> None:
        """
        Verifica che lo stato active/replaced dei voti coincida con lo stato
        pubblicato nelle receipt sulla Bulletin Board.
        """
        print("\n--- Controllo coerenza status receipt ---")

        board_by_receipt = {
            receipt.get("receipt_id"): receipt
            for receipt in bulletin_board
        }

        for vote in votes:
            receipt_id = vote.get("receipt_id")
            vote_status = vote.get("status")

            board_receipt = board_by_receipt.get(receipt_id)

            if board_receipt is None:
                continue

            board_status = board_receipt.get("status")

            if vote_status != board_status:
                self.log_failure(
                    f"Status incoerente per {receipt_id}: "
                    f"votes.json={vote_status}, bulletin_board={board_status}"
                )
            else:
                self.log_success(
                    f"Status coerente per {receipt_id}: {vote_status}"
                )

    def audit_single_active_vote_per_pseudonym(
        self,
        votes: List[Dict[str, Any]],
    ) -> None:
        """
        Verifica che per ciascun pseudonym ci sia al massimo un voto active.
        """
        print("\n--- Controllo revoting: un solo voto active per pseudonym ---")

        active_count_by_pseudonym = {}

        for vote in votes:
            if vote.get("status") == VOTE_STATUS_ACTIVE:
                pseudonym = vote.get("pseudonym")
                active_count_by_pseudonym[pseudonym] = (
                    active_count_by_pseudonym.get(pseudonym, 0) + 1
                )

        if not active_count_by_pseudonym:
            self.log_failure("Nessun voto active trovato.")
            return

        for pseudonym, count in active_count_by_pseudonym.items():
            if count > 1:
                self.log_failure(
                    f"Pseudonym {pseudonym} ha {count} voti active."
                )
            else:
                self.log_success(
                    f"Pseudonym {pseudonym} ha un solo voto active."
                )

    def audit_valid_statuses(self, votes: List[Dict[str, Any]]) -> None:
        """
        Verifica che ogni voto abbia uno stato ammesso.
        """
        print("\n--- Controllo stati dei voti ---")

        valid_statuses = {
            VOTE_STATUS_ACTIVE,
            VOTE_STATUS_REPLACED,
        }

        for vote in votes:
            receipt_id = vote.get("receipt_id")
            status = vote.get("status")

            if status not in valid_statuses:
                self.log_failure(
                    f"Stato non valido per {receipt_id}: {status}"
                )
            else:
                self.log_success(
                    f"Stato valido per {receipt_id}: {status}"
                )

    def audit_tally_consistency(
        self,
        votes: List[Dict[str, Any]],
        tally_result: Dict[str, Any],
    ) -> None:
        """
        Verifica la coerenza tra numero di voti active e risultato finale.
        """
        print("\n--- Controllo coerenza risultato finale ---")

        if not tally_result:
            self.log_failure("Risultato finale assente.")
            return

        active_votes = [
            vote for vote in votes
            if vote.get("status") == VOTE_STATUS_ACTIVE
        ]

        active_count = len(active_votes)

        total_valid_votes = tally_result.get("total_valid_votes")

        if total_valid_votes != active_count:
            self.log_failure(
                f"Totale voti validi incoerente: "
                f"active={active_count}, risultato={total_valid_votes}"
            )
        else:
            self.log_success(
                f"Totale voti validi coerente: {total_valid_votes}"
            )

        sum_candidates = (
            tally_result.get("candidate_1_votes", 0)
            + tally_result.get("candidate_2_votes", 0)
            + tally_result.get("candidate_3_votes", 0)
        )

        if sum_candidates != total_valid_votes:
            self.log_failure(
                f"Somma voti candidati incoerente: "
                f"somma={sum_candidates}, total_valid_votes={total_valid_votes}"
            )
        else:
            self.log_success(
                "Somma dei voti dei candidati coerente con total_valid_votes."
            )

    def audit_tally_signature_presence(self, tally_result: Dict[str, Any]) -> None:
        """
        Verifica che il risultato finale contenga una firma digitale.

        In questa versione controlliamo la presenza della firma.
        La verifica crittografica della firma può essere aggiunta se il payload
        firmato viene ricostruito esattamente come nel Tallying Server.
        """
        print("\n--- Controllo presenza firma risultato ---")

        signature = tally_result.get("signature_tally")

        if not signature:
            self.log_failure("signature_tally mancante nel risultato finale.")
        else:
            self.log_success("signature_tally presente nel risultato finale.")

    def audit_logs_presence(self, logs: List[Dict[str, Any]]) -> None:
        """
        Verifica che siano presenti eventi di log.
        """
        print("\n--- Controllo presenza log ---")

        if not logs:
            self.log_failure("Nessun evento presente nel log.")
        else:
            self.log_success(f"Log presenti: {len(logs)} eventi registrati.")

    def run_full_audit(self) -> bool:
        """
        Esegue tutti i controlli di audit.
        """
        print("========================================")
        print(" AVVIO AUDIT DEL PROCESSO ELETTORALE")
        print("========================================")

        votes, bulletin_board, logs, tally_result = self.load_data()

        self.audit_valid_statuses(votes)
        self.audit_receipts_match_votes(votes, bulletin_board)
        self.audit_receipt_status_consistency(votes, bulletin_board)
        self.audit_single_active_vote_per_pseudonym(votes)
        self.audit_tally_consistency(votes, tally_result)
        self.audit_tally_signature_presence(tally_result)
        self.audit_logs_presence(logs)

        print("\n========================================")

        if self.audit_passed:
            print("VERDETTO: AUDIT PASSED")
        else:
            print("VERDETTO: AUDIT FAILED")

        print("========================================")

        return self.audit_passed


def run_audit() -> bool:
    """
    Funzione comoda da chiamare da altri file, ad esempio demo_client.py.
    """
    auditor = AuditModule()
    return auditor.run_full_audit()


if __name__ == "__main__":
    run_audit()
