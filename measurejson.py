"""
measurejson.py

Modulo di utilità per l'analisi quantitativa dei dati del protocollo.
Fornisce funzioni per calcolare l'overhead di rete misurando la dimensione 
in byte dei payload serializzati in formato JSON.
"""

import json

def measure(obj, name):

    # Serializza un oggetto in formato JSON e ne calcola la dimensione esatta in Byte.

    # Questo calcolo permette di valutare l'impatto sul canale di comunicazione
    # e l'efficienza delle strutture dati crittografiche introdotte nel prototipo.

    # Ritorna la dimensione calcolata (int).

    json_bytes = json.dumps(obj).encode("utf-8")
    size = len(json_bytes)
    print(f"{name}: {size} Byte")
    return size
