"""UI translations.

English text is the source string and the default. Add a language by
putting its name in LANGUAGES and its translations in TRANSLATIONS.
Missing entries stay in English.
"""

LANGUAGES = {
    "en": "English",
    "it": "Italiano",
}

TRANSLATIONS = {
    "it": {
        "Wiredigg - Advanced Network Analysis Tool": "Wiredigg - Strumento avanzato di analisi di rete",
        "Language:": "Lingua:",
        "Interface:": "Interfaccia:",
        "Protocol:": "Protocollo:",
        "IP:": "IP:",
        "Port:": "Porta:",
        "Port": "Porta",
        "Apply": "Applica",
        "Reset": "Reimposta",
        "Promiscuous Mode": "Modalità promiscua",
        "No active filters": "Nessun filtro attivo",
        "Active filters": "Filtri attivi",
        "Start capture": "Avvia cattura",
        "Stop capture": "Arresta cattura",
        "Save capture": "Salva cattura",
        "Load capture": "Carica cattura",
        "Reset ML Model": "Reimposta modello ML",
        "Generate test traffic": "Genera traffico di test",
        "Interface info": "Info interfaccia",
        "Send simple packet": "Invia pacchetto semplice",
        "Packets": "Pacchetti",
        "Statistics": "Statistiche",
        "Protocols": "Protocolli",
        "Network flows": "Flussi di rete",
        "Security Analysis": "Analisi di sicurezza",
        "Analyze Threats": "Analizza minacce",
        "ML Detection": "Rilevamento ML",
        "Batch Actions": "Azioni di gruppo",
        "IoT/Cloud": "IoT/Cloud",
        "Identify IoT devices": "Identifica dispositivi IoT",
        "Analyze cloud protocols": "Analizza protocolli cloud",
        "Predictive analytics": "Analisi predittiva",
        "Generate predictions": "Genera previsioni",
        "Viewing options": "Opzioni di visualizzazione",
        "Automatic scroll": "Scorrimento automatico",
        "Wiredigg Ready - Select an interface and start capturing": "Wiredigg pronto - Seleziona un'interfaccia e avvia la cattura",
        "No.": "N.",
        "Time": "Ora",
        "Source": "Sorgente",
        "Destination": "Destinazione",
        "Protocol": "Protocollo",
        "Length": "Lunghezza",
        "Information": "Informazioni",
        "Timestamp": "Data e ora",
        "Threat type": "Tipo di minaccia",
        "Severity": "Gravità",
        "Description": "Descrizione",
        "Device type": "Tipo di dispositivo",
        "Manufacturer": "Produttore",
        "Traffic": "Traffico",
        "Risk": "Rischio",
        "Select the protocol to filter": "Seleziona il protocollo da filtrare",
        "Filter by source or destination IP address": "Filtra per IP di origine o destinazione",
        "Filter by source or destination port": "Filtra per porta di origine o destinazione",
        "Apply selected filters": "Applica i filtri selezionati",
        "Remove all filters": "Rimuovi tutti i filtri",
        "If enabled, the view automatically scrolls to show new packets": "Se attivo, la vista scorre automaticamente sui nuovi pacchetti",
        "IP destination:": "IP destinazione:",
        "Data:": "Dati:",
        "Status": "Stato",
        "Ready for sending": "Pronto per l'invio",
        "Common ports": "Porte comuni",
        "Send": "Invia",
        "Check Port": "Verifica porta",
        "Cancel": "Annulla",
        "Filter by severity": "Filtra per gravità",
        "No item selected. Select at least one ML anomaly in the list.": "Nessun elemento selezionato. Seleziona almeno un'anomalia ML nella lista.",
        "You selected {count} items, but none of them is an ML anomaly.\nOnly anomalies detected by machine learning can be reported as false positives.": "Hai selezionato {count} elementi, ma nessuno è un'anomalia ML.\nSolo le anomalie rilevate dal machine learning possono essere segnalate come falsi positivi.",
        "No ML anomaly selected": "Nessuna anomalia ML selezionata",
        "Warning": "Attenzione",
        "{count} selected items do not contain a valid packet index.": "{count} elementi selezionati non contengono un indice pacchetto valido.",
        "All {count} selected packets have already been marked as false positives.": "Tutti i {count} pacchetti selezionati sono già stati contrassegnati come falsi positivi.",
        "No valid packet to mark as a false positive.": "Nessun pacchetto valido da contrassegnare come falso positivo.",
        "You selected {total} anomalies:\n- {already} have already been marked as false positives\n- {new} will be marked as new false positives\n\nMark the new false positives?": "Hai selezionato {total} anomalie:\n- {already} sono già state contrassegnate come falsi positivi\n- {new} saranno contrassegnate come nuovi falsi positivi\n\nVuoi contrassegnare i nuovi falsi positivi?",
        "Do you want to report {count} anomalies as false positives?\n\nThis helps the model learn and improve its accuracy.": "Vuoi segnalare {count} anomalie come falsi positivi?\n\nQuesto aiuta il modello ad apprendere e a migliorare la precisione.",
        "Confirm": "Conferma",
        "Operation completed": "Operazione completata",
        "{count} new packets marked as false positives.": "{count} nuovi pacchetti contrassegnati come falsi positivi.",
        "Model improvement": "Miglioramento del modello",
        "You have reported {count} packets as false positives.\n\nUpdate the ML model to improve accuracy?\nThis uses the reported packets as known examples of normal traffic.": "Hai segnalato {count} pacchetti come falsi positivi.\n\nVuoi aggiornare il modello ML per migliorare la precisione?\nI pacchetti segnalati saranno usati come esempi noti di traffico normale.",
        "ML model update": "Aggiornamento modello ML",
        "Connections": "Connessioni",
        "Direction": "Direzione",
        "Category": "Categoria",
        "Provider": "Provider",
        "Domain": "Dominio",
        "Protocol distribution": "Distribuzione protocolli",
        "Number of packets": "Numero di pacchetti",
        "unknown interface": "interfaccia sconosciuta",
        "Background ML {mode} training finished ({count} packets analyzed)": "Addestramento ML {mode} in background completato ({count} pacchetti analizzati)",
        "Packet #{packet_id} • {timestamp} • Severity: {severity}": "Pacchetto #{packet_id} • {timestamp} • Gravità: {severity}",
        "Protocol: {proto} • Ports: {sport} → {dport}": "Protocollo: {proto} • Porte: {sport} → {dport}",
        "Known IP: {kind}, Severity: {severity}": "IP conosciuto: {kind}, Gravità: {severity}",
        "Ollama unavailable": "Ollama non disponibile",
        "Ollama is unreachable. Continue with ML analysis only?": "Ollama non è raggiungibile. Vuoi continuare solo con l'analisi ML?",
    },
}

_language = "en"


def available_languages():
    return dict(LANGUAGES)


def get_language():
    return _language


def set_language(code):
    global _language
    _language = code if code in LANGUAGES else "en"


def translate(text):
    if not isinstance(text, str) or _language == "en":
        return text
    return TRANSLATIONS.get(_language, {}).get(text, text)
