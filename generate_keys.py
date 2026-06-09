"""
generate_keys.py

Script per generare le coppie di chiavi RSA usate nel prototipo.

Vengono generate le chiavi per:
- Authentication & Registration Server;
- Election Server;
- Tallying Server.

Le chiavi vengono salvate nella cartella keys/.
"""

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from config import (
    KEYS_DIR,
    RSA_KEY_SIZE,
    RSA_PUBLIC_EXPONENT,
)


def generate_and_save_keys(key_name: str) -> None:
    """
    Genera una coppia di chiavi RSA e la salva in formato PEM.

    key_name indica il nome dell'entità:
    - auth
    - election
    - tally
    """

    print(f"Generazione delle chiavi RSA per: {key_name}...")

    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )

    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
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

    print(f"Chiave privata salvata in: {private_key_path}")
    print(f"Chiave pubblica salvata in:  {public_key_path}\n")


def main() -> None:
    """
    Genera tutte le coppie di chiavi necessarie al prototipo.
    """

    KEYS_DIR.mkdir(parents=True, exist_ok=True)

    entities = ["auth", "election", "tally"]

    for entity in entities:
        generate_and_save_keys(entity)

    print("Tutte le chiavi sono state generate correttamente nella cartella keys/.")


if __name__ == "__main__":
    main()
