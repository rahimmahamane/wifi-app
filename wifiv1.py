# -*- coding: utf-8 -*-

"""
Outil de Pentest Wi-Fi avec IA
==============================
Un script Python pour le pentest Wi-Fi qui intègre l'intelligence artificielle
pour l'analyse de paquets et la détection d'anomalies.

Avertissement : Ce script est destiné à un usage éducatif et éthique uniquement.
Utilisez-le exclusivement sur des réseaux pour lesquels vous avez une autorisation
écrite explicite. L'utilisation non autorisée est illégale et punissable.

Dépendances :
- scapy : Pour la capture et la manipulation de paquets. (pip install scapy)
- scikit-learn : Pour les modèles de machine learning. (pip install scikit-learn)
- pandas : Pour la manipulation des données. (pip install pandas)
- tqdm : Pour la barre de progression. (pip install tqdm)

Note : Ce script doit être exécuté avec les privilèges root (sudo) pour accéder
à l'interface Wi-Fi en mode moniteur.

Exemple d'utilisation :
sudo python3 wifi_pentest_ai.py --interface wlan0
"""

import sys
import argparse
import subprocess
import logging
from scapy.all import sniff, Dot11, Packet, RadioTap
from scapy.all import conf, get_if_list
import pandas as pd
from sklearn.ensemble import IsolationForest
from tqdm import tqdm
from datetime import datetime

# Configure Scapy pour qu'il soit moins verbeux
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
conf.verb = 0

# --- Classe pour la détection d'anomalies ---

class AnomalyDetector:
    """
    Détecteur d'anomalies basé sur l'apprentissage automatique (IsolationForest).
    """
    def __init__(self, contamination=0.05):
        self.model = IsolationForest(contamination=contamination, random_state=42)
        self.features_df = pd.DataFrame(columns=['packet_size', 'rssi', 'is_beacon', 'is_probe_request'])

    def add_packet_data(self, packet_data):
        """Ajoute les données d'un paquet pour l'entraînement."""
        self.features_df = pd.DataFrame(packet_data)
        self.features_df = self.features_df.fillna(0) # Gérer les valeurs manquantes

    def train_model(self):
        """Entraîne le modèle sur les données collectées."""
        if len(self.features_df) > 10:
            self.model.fit(self.features_df)
            print("Modèle d'IA entraîné avec succès pour la détection d'anomalies.")
        else:
            print("Pas assez de données pour l'entraînement du modèle d'IA.")

    def predict_anomalies(self, new_data):
        """Prédit si de nouveaux paquets sont anormaux."""
        if len(self.features_df) > 10:
            new_df = pd.DataFrame([new_data], columns=self.features_df.columns)
            predictions = self.model.predict(new_df)
            return predictions == -1  # -1 pour les anomalies, 1 pour les normales
        return False

# --- Fonctions principales du script ---

def put_interface_in_monitor_mode(interface):
    """Met l'interface Wi-Fi en mode moniteur en utilisant aircrack-ng."""
    print(f"[!] Tentative de mise en mode moniteur de l'interface {interface}...")
    try:
        subprocess.run(["airmon-ng", "check", "kill"], check=True, capture_output=True)
        subprocess.run(["sudo", "airmon-ng", "start", interface], check=True, capture_output=True)
        print(f"[+] L'interface {interface} est maintenant en mode moniteur.")
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"[-] Échec de la mise en mode moniteur : {e}")
        sys.exit(1)

def packet_handler(packet, detector):
    """
    Gère chaque paquet capturé, extrait les caractéristiques et les envoie à l'IA.
    """
    packet_data = {}
    if packet.haslayer(RadioTap):
        # RSSI (Received Signal Strength Indicator)
        rssi = packet.dBm_AntSignal if 'dBm_AntSignal' in packet.fields else -1
        packet_data['rssi'] = rssi
    else:
        packet_data['rssi'] = -1

    packet_data['packet_size'] = len(packet)
    packet_data['is_beacon'] = 1 if packet.haslayer(Dot11) and packet.type == 0 and packet.subtype == 8 else 0
    packet_data['is_probe_request'] = 1 if packet.haslayer(Dot11) and packet.type == 0 and packet.subtype == 4 else 0

    detector.add_packet_data([packet_data])


def main(interface, scan_duration, show_anomalies):
    """Fonction principale pour orchestrer le scan."""

    # Vérification des privilèges
    if sys.platform.startswith('linux') and sys.geteuid()!= 0:
        print("[-] Ce script doit être exécuté en tant que root.")
        sys.exit(1)

    # Création du détecteur d'anomalies
    detector = AnomalyDetector()

    # Phase 1 : Collecte des données pour l'entraînement du modèle d'IA
    print(f"[*] Phase de collecte de données. Capture de paquets pendant {scan_duration} secondes...")
    with tqdm(total=scan_duration, desc="Collecte") as pbar:
        sniff(iface=interface, prn=lambda p: packet_handler(p, detector), timeout=scan_duration, store=0)
        pbar.update(scan_duration)

    # Phase 2 : Entraînement du modèle d'IA
    detector.train_model()

    # Phase 3 : Détection d'anomalies en temps réel
    print("\n[*] Début de l'analyse en temps réel. Le script restera en écoute.")
    print("[*] Les anomalies détectées seront affichées ci-dessous...")
    
    # Prise en charge des nouveaux paquets pour la détection
    def real_time_handler(packet):
        packet_data = {}
        if packet.haslayer(RadioTap):
            rssi = packet.dBm_AntSignal if 'dBm_AntSignal' in packet.fields else -1
            packet_data['rssi'] = rssi
        else:
            packet_data['rssi'] = -1

        packet_data['packet_size'] = len(packet)
        packet_data['is_beacon'] = 1 if packet.haslayer(Dot11) and packet.type == 0 and packet.subtype == 8 else 0
        packet_data['is_probe_request'] = 1 if packet.haslayer(Dot11) and packet.type == 0 and packet.subtype == 4 else 0
        
        # Le modèle est entraîné sur les données collectées.
        # Ici, nous faisons une prédiction sur le nouveau paquet.
        if show_anomalies and detector.predict_anomalies(packet_data):
            print(f" ANOMALIE DÉTECTÉE : {packet.summary()}")


    sniff(iface=interface, prn=real_time_handler, store=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Outil de Pentest Wi-Fi avec IA")
    parser.add_argument("--interface", "-i", required=True, help="Interface Wi-Fi à utiliser (ex: wlan0).")
    parser.add_argument("--duration", "-d", type=int, default=30, help="Durée de la phase de collecte de données en secondes. (Défaut: 30)")
    parser.add_argument("--anomalies", "-a", action="store_true", help="Afficher les anomalies en temps réel.")

    args = parser.parse_args()

    # Mettre l'interface en mode moniteur
    put_interface_in_monitor_mode(args.interface)
    
    # Exécuter l'outil principal
    main(f"{args.interface}wlanmon", args.duration, args.anomalies)

    # Remettre l'interface en mode géré (géré par aircrack-ng)
    subprocess.run(["airmon-ng", "stop", f"{args.interface}mon"], check=True, capture_output=True)
    print("\n[+] Fin du scan. L'interface a été remise en mode géré.")

