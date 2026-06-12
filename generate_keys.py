"""
generate_keys.py

Script per generare le coppie di chiavi RSA usate nel prototipo.

Vengono generate le chiavi per:
- Authentication & Registration Server;
- Election Server;
- Tallying Server.

Le chiavi private vengono protette tramite passphrase.
Le chiavi vengono salvate nella cartella keys/.
"""

import string
from getpass import getpass

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from config import (
    KEYS_DIR,
    RSA_KEY_SIZE,
    RSA_PUBLIC_EXPONENT,
)


def is_valid_passphrase(passphrase: str) -> bool:
    """
    Controlla che la passphrase rispetti i requisiti minimi.

    Requisiti:
    - almeno 6 caratteri;
    - almeno un numero;
    - almeno un simbolo.
    """

    if len(passphrase) < 6:
        return False

    has_digit = any(char.isdigit() for char in passphrase)
    has_symbol = any(char in string.punctuation for char in passphrase)

    return has_digit and has_symbol


def ask_passphrase(key_name: str) -> str:
    """
    Chiede all'utente una passphrase per proteggere la chiave privata.

    La passphrase non viene mostrata a schermo.
    La passphrase deve rispettare alcuni requisiti minimi di complessità:
    - almeno 6 caratteri;
    - almeno un numero;
    - almeno un simbolo.
    """

    while True:
        passphrase = getpass(
            f"Inserisci passphrase per {key_name}_private.pem "
            "(minimo 6 caratteri, almeno un numero e almeno un simbolo): "
        )

        if not is_valid_passphrase(passphrase):
            print(
                "Errore: la passphrase deve contenere almeno 6 caratteri, "
                "almeno un numero e almeno un simbolo.\n"
            )
            continue

        confirm = getpass("Conferma passphrase: ")

        if passphrase != confirm:
            print("Errore: le passphrase non coincidono. Riprova.\n")
            continue

        return passphrase


def generate_and_save_keys(key_name: str) -> None:
    """
    Genera una coppia di chiavi RSA e la salva in formato PEM.

    key_name indica il nome dell'entità:
    - auth
    - election
    - tally
    """

    print(f"\nGenerazione delle chiavi RSA per: {key_name}...")

    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )

    public_key = private_key.public_key()

    passphrase = ask_passphrase(key_name)

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            passphrase.encode("utf-8")
        ),
    )

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_key_path = KEYS_DIR / f"{key_name}_private.pem"
    public_key_path = KEYS_DIR / f"{key_name}_public.pem"

    with open(private_key_path, "wb") as private_file:
        private_file.write(private_pem)

    with open(public_key_path, "wb") as public_file:
        public_file.write(public_pem)

    print(f"Chiave privata cifrata salvata in: {private_key_path}")
    print(f"Chiave pubblica salvata in:          {public_key_path}")


def main() -> None:
    """
    Genera tutte le coppie di chiavi necessarie al prototipo.
    """

    KEYS_DIR.mkdir(parents=True, exist_ok=True)

    entities = ["auth", "election", "tally"]

    for entity in entities:
        generate_and_save_keys(entity)

    print("\nTutte le chiavi sono state generate correttamente nella cartella keys/.")


if __name__ == "__main__":
    main()
