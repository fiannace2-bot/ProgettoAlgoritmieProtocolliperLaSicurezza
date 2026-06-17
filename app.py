#Importa la classe Flask dal modulo flask
from flask import Flask

#Crea un'instanza della classe Flask
app = Flask(__name__)

#Dice a Flask cosa fare quando qualcuno visita la pagina
@app.route("/")
def hello_world():
# Restituisce una stringa in formato HTML che verrà visualizzata nel browser
    return "<p>Hello, World!</p>"

# Verifica se il file viene eseguito direttamente (e non importato come modulo in un altro script) 
if __name__ == "__main__":
# Avvia il server web locale 
# 'debug=True' permette di ricaricare l'app automaticamente quando modifichi il codice
# e mostra gli errori dettagliati nel browser in caso di problemi
    app.run(debug=True)
