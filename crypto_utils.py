"""
crypto_utils.py

Questo modulo contiene le funzioni crittografiche usate nel prototipo:
- caricamento chiavi RSA;
- firma digitale;
- verifica firma;
- cifratura ibrida del voto;
- decifratura del voto;
- hash SHA-256;
- generazione di nonce.

Le strutture dei messaggi sono definite in models.py.
"""

import base64
import json
import os
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from config import AES_KEY_SIZE_BYTES, AES_GCM_NONCE_SIZE


def bytes_to_b64(data: bytes) -> str:
    """
    Converte bytes in stringa base64.

    Serve perché i bytes non possono essere salvati direttamente in JSON.
    """
    return base64.b64encode(data).decode("utf-8")


def b64_to_bytes(data: str) -> bytes:
    """
    Converte una stringa base64 in bytes.
    """
    return base64.b64decode(data.encode("utf-8"))


def serialize_data(data: Any) -> bytes:
    """
    Converte un dato Python in bytes in modo stabile.

    Se il dato è un dizionario o una lista, viene convertito in JSON ordinato.
    Questo è importante per firme e hash: lo stesso contenuto deve produrre
    sempre la stessa rappresentazione.
    """
    if isinstance(data, bytes):
        return data

    if isinstance(data, str):
        return data.encode("utf-8")

    return json.dumps(data, sort_keys=True).encode("utf-8")


def load_private_key(path: str, passphrase: str | None = None):
    """
    Carica una chiave privata RSA da un file PEM.

    Se la chiave è protetta da passphrase, la passphrase deve essere fornita.
    """

    password_bytes = passphrase.encode("utf-8") if passphrase else None

    with open(path, "rb") as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=password_bytes,
        )

    return private_key


def load_public_key(path: str):
    """
    Carica una chiave pubblica RSA da un file PEM.
    """

    with open(path, "rb") as key_file:
        public_key = serialization.load_pem_public_key(key_file.read())

    return public_key


def sign_data(private_key, data: Any) -> str:
    """
    Firma i dati usando RSA-PSS e SHA-256.

    Restituisce la firma in base64, così può essere salvata in JSON.
    """

    data_bytes = serialize_data(data)

    signature = private_key.sign(
        data_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    return bytes_to_b64(signature)


def verify_signature(public_key, data: Any, signature: str) -> bool:
    """
    Verifica una firma digitale RSA-PSS.

    La firma viene ricevuta in formato base64.
    """

    data_bytes = serialize_data(data)
    signature_bytes = b64_to_bytes(signature)

    try:
        public_key.verify(
            signature_bytes,
            data_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True

    except Exception:
        return False


def encrypt_ballot(ballot: dict, tally_public_key) -> dict:
    """
    Esegue la cifratura ibrida della scheda.

    Passaggi:
    1. serializza la scheda in JSON;
    2. genera una chiave simmetrica temporanea K_session;
    3. cifra la scheda con AES-GCM;
    4. cifra K_session con RSA-OAEP usando PK_tally;
    5. restituisce una struttura compatibile con models.py.
    """

    ballot_bytes = serialize_data(ballot)

    # Chiave simmetrica temporanea AES-256.
    k_session = os.urandom(AES_KEY_SIZE_BYTES)

    # Nonce per AES-GCM.
    aes_nonce = os.urandom(AES_GCM_NONCE_SIZE)

    # Cifratura AES-GCM della scheda.
    cipher = Cipher(algorithms.AES(k_session), modes.GCM(aes_nonce))
    encryptor = cipher.encryptor()

    encrypted_vote = encryptor.update(ballot_bytes) + encryptor.finalize()
    tag = encryptor.tag

    # Cifratura RSA-OAEP della chiave simmetrica.
    encrypted_session_key = tally_public_key.encrypt(
        k_session,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    return {
        "encrypted_vote": bytes_to_b64(encrypted_vote),
        "encrypted_session_key": bytes_to_b64(encrypted_session_key),
        "encryption_metadata": {
            "algorithm": "AES-256-GCM + RSA-OAEP",
            "aes_nonce": bytes_to_b64(aes_nonce),
            "tag": bytes_to_b64(tag),
        },
    }


def decrypt_ballot(encrypted_ballot: dict, tally_private_key) -> dict:
    """
    Decifra una scheda cifrata con cifratura ibrida.

    Passaggi:
    1. decifra K_session con RSA-OAEP usando SK_tally;
    2. usa K_session per decifrare encrypted_vote con AES-GCM;
    3. restituisce la scheda originale come dizionario Python.
    """

    encrypted_vote = b64_to_bytes(encrypted_ballot["encrypted_vote"])
    encrypted_session_key = b64_to_bytes(encrypted_ballot["encrypted_session_key"])

    metadata = encrypted_ballot["encryption_metadata"]
    aes_nonce = b64_to_bytes(metadata["aes_nonce"])
    tag = b64_to_bytes(metadata["tag"])

    # Decifra la chiave simmetrica temporanea.
    k_session = tally_private_key.decrypt(
        encrypted_session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # Decifra il voto.
    cipher = Cipher(algorithms.AES(k_session), modes.GCM(aes_nonce, tag))
    decryptor = cipher.decryptor()

    ballot_bytes = decryptor.update(encrypted_vote) + decryptor.finalize()

    return json.loads(ballot_bytes.decode("utf-8"))


def hash_data(data: Any) -> str:
    """
    Calcola SHA-256 sui dati forniti.

    Restituisce l'hash in formato esadecimale, comodo per receipt e log.
    """

    data_bytes = serialize_data(data)

    digest = hashes.Hash(hashes.SHA256())
    digest.update(data_bytes)

    return digest.finalize().hex()


def generate_nonce(length: int = 16) -> str:
    """
    Genera un nonce crittograficamente sicuro.

    Restituisce il nonce in base64, così può essere salvato in JSON.
    """

    return bytes_to_b64(os.urandom(length))
