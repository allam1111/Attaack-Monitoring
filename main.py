import os
import pandas as pd
import joblib
from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime
import warnings

# Suppress scikit-learn warnings about missing feature names
warnings.filterwarnings("ignore", category=UserWarning) 

print("[*] Loading AI Models...")
try:
    rf_model = joblib.load('models/random_forest.joblib')
    iso_model = joblib.load('models/isolation_forest.joblib')
    print("[+] Models loaded successfully.")
except Exception as e:
    print(f"[!] Error loading models: {e}")
    print("[!] Please run 'train_model.py' first.")
    exit(1)

def alert_manager(timestamp, src, dst, proto, reason_type):
    """
    Handles logging and alerting when a threat is detected.
    """
    # Using simple ANSI escape sequences for text coloring in terminal
    msg = f"[{timestamp}] [!] THREAT DETECTED: {reason_type} | Proto: {proto} | {src} -> {dst}"
    print(f"\033[91m{msg}\033[0m") 
    
    # Log to an alerts file
    with open('alerts.log', 'a', encoding='utf-8') as f:
        f.write(msg + '\n')

def process_live_packet(packet):
    """
    Extracts features from the live packet and feeds it to the AI Models.
    Expected features from Phase 2: ['payload_size', 'src_port', 'dst_port']
    """
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        payload_size = len(packet[IP].payload)
        
        src_port = 0
        dst_port = 0
        proto_name = "Other"
        
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            proto_name = "TCP"
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            proto_name = "UDP"
            
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        # Create a DataFrame for prediction (to match training structure)
        features = pd.DataFrame([{
            'payload_size': payload_size,
            'src_port': src_port,
            'dst_port': dst_port
        }])
        
        # 1. Supervised Model Check (Random Forest for Known Attacks like Brute Force)
        rf_prediction = rf_model.predict(features)[0]
        
        if rf_prediction != 'Normal':
            alert_manager(timestamp, f"{src_ip}:{src_port}", f"{dst_ip}:{dst_port}", proto_name, f"Known Attack ({rf_prediction})")
            return # We already caught an attack, no need to check anomalies on this packet
            
        # 2. Unsupervised Model Check (Isolation Forest for Anomaly / Weird Traffic)
        # Returns -1 for outliers (anomalies) and 1 for inliers (normal)
        iso_prediction = iso_model.predict(features)[0]
        
        if iso_prediction == -1:
            alert_manager(timestamp, f"{src_ip}:{src_port}", f"{dst_ip}:{dst_port}", proto_name, "Anomaly/Weird Traffic")
            return
            
        # If both models declare the packet as 'Normal', we stay silent to avoid terminal spam
        # In a full SIEM, we might log it in a low-level access log.
        
def start_engine(interface=None):
    print("\n" + "="*55)
    print("    AI INTRUSION DETECTION SYSTEM ENGINE STARTED    ")
    print("="*55)
    if interface:
        print(f"[*] Monitoring network interface: {interface}")
    else:
        print("[*] Monitoring default network interface")
    print("[*] AI Models are analyzing traffic in real-time...")
    print("[*] Alerts will be displayed below and saved to 'alerts.log'")
    print("[*] Press Ctrl+C to stop.")
    print("="*55 + "\n")
    
    # prn=process_live_packet intercepts every packet and runs the ML scan on it
    sniff(iface=interface, prn=process_live_packet, store=False)

if __name__ == "__main__":
    try:
        start_engine()
    except KeyboardInterrupt:
        print("\n[*] AI Engine stopped.")
    except Exception as e:
        print(f"\n[!] Engine Error: {e}")
