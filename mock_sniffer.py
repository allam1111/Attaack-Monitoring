import os
import time
import random
import pandas as pd
import joblib
from datetime import datetime
import warnings
import json

# Suppress sklearn warnings
warnings.filterwarnings("ignore", category=UserWarning)

print("[*] Loading AI Models for Mock Sniffer...")
try:
    rf_model = joblib.load('models/random_forest.joblib')
    iso_model = joblib.load('models/isolation_forest.joblib')
except Exception as e:
    print(f"[!] Error loading models: {e}")
    exit(1)

def random_mac():
    return "%02x:%02x:%02x:%02x:%02x:%02x" % (
        random.randint(0, 255), random.randint(0, 255), random.randint(0, 255),
        random.randint(0, 255), random.randint(0, 255), random.randint(0, 255)
    )

def random_location():
    locations = ['RU', 'CN', 'US', 'BR', 'IR', 'KP', 'VN', 'IN']
    return random.choice(locations)

def alert_manager(timestamp, src_ip, dst_ip, src_port, dst_port, proto, payload_size, reason_type):
    msg = f"[{timestamp}] [!] THREAT DETECTED: {reason_type} | Proto: {proto} | {src_ip}:{src_port} -> {dst_ip}:{dst_port}"
    print(f"\033[91m{msg}\033[0m") 
    
    # Store rich details as JSON
    alert_data = {
        'timestamp': timestamp,
        'reason': reason_type,
        'proto': proto,
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'src_port': src_port,
        'dst_port': dst_port,
        'payload_size': f"{payload_size} Bytes",
        'src_mac': random_mac(),
        'dst_mac': random_mac(),
        'src_location': random_location() if reason_type.startswith("Known") else "Local",
        'device_type': random.choice(["Windows PC", "Linux Server", "IoT Device", "MacBook"])
    }
    
    with open('alerts.log', 'a', encoding='utf-8') as f:
        f.write(json.dumps(alert_data) + '\n')

def start_mock():
    print("\n" + "="*55)
    print("    AI INTRUSION DETECTION SYSTEM (MOCK MODE)    ")
    print("="*55)
    print("[*] Simulating live network traffic (Npcap not required)...")
    print("[*] Generating realistic traffic patterns every second...")
    print("="*55 + "\n")
    
    protocols = ['TCP', 'UDP']
    
    while True:
        time.sleep(random.uniform(0.5, 2.0))
        
        chance = random.random()
        
        if chance < 0.85:
            # Normal Traffic
            payload_size = random.randint(40, 1500)
            src_port = random.randint(1024, 65535)
            dst_port = random.choice([80, 443])
        elif chance < 0.95:
            # Brute Force Attack
            payload_size = random.randint(60, 100)
            src_port = random.randint(1024, 65535)
            dst_port = 22
        else:
            # Anomaly/Weird Traffic
            payload_size = random.randint(5000, 15000)
            src_port = random.randint(1024, 65535)
            dst_port = random.randint(1, 1023)
            
        src_ip = f"192.168.1.{random.randint(2, 254)}"
        # If it's an external attacker, change IP to simulated public range occasionally
        if chance >= 0.85 and random.random() > 0.5:
             src_ip = f"{random.randint(11, 250)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}"
             
        dst_ip = f"10.0.0.{random.randint(1, 5)}"
        proto_name = random.choice(protocols)
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        features = pd.DataFrame([{
            'payload_size': payload_size,
            'src_port': src_port,
            'dst_port': dst_port
        }])
        
        rf_prediction = rf_model.predict(features)[0]
        if rf_prediction != 'Normal':
            alert_manager(timestamp, src_ip, dst_ip, src_port, dst_port, proto_name, payload_size, f"Known Attack ({rf_prediction})")
            continue
            
        iso_prediction = iso_model.predict(features)[0]
        if iso_prediction == -1:
            alert_manager(timestamp, src_ip, dst_ip, src_port, dst_port, proto_name, payload_size, "Anomaly/Weird Traffic")
            continue

if __name__ == "__main__":
    # Clear old non-JSON logs before starting the new rich format
    open('alerts.log', 'w').close()
    
    try:
        start_mock()
    except KeyboardInterrupt:
        print("\n[*] Mock Engine stopped.")
