import os
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib

def generate_mock_data(n_samples=5000):
    np.random.seed(42)
    # Features: payload_size, src_port, dst_port
    # We will simplify features for this mockup to demonstrate the IDS capability
    
    # Normal traffic: small to medium payload, random high src ports, common dst ports (80, 443)
    normal_data = pd.DataFrame({
        'payload_size': np.random.randint(40, 1500, int(n_samples * 0.8)),
        'src_port': np.random.randint(1024, 65535, int(n_samples * 0.8)),
        'dst_port': np.random.choice([80, 443, 53], int(n_samples * 0.8)),
        'label': 'Normal'
    })
    
    # Brute Force attack (e.g., SSH login attempts): small payload, same dst port (22) repeated
    bf_data = pd.DataFrame({
        'payload_size': np.random.randint(60, 100, int(n_samples * 0.15)),
        'src_port': np.random.randint(1024, 65535, int(n_samples * 0.15)),
        'dst_port': 22,
        'label': 'Brute Force'
    })
    
    # Anomalous/Weird traffic: massive payload or unusual unprivileged ports to typical targets
    anom_data = pd.DataFrame({
        'payload_size': np.random.randint(5000, 15000, int(n_samples * 0.05)),
        'src_port': np.random.randint(1024, 65535, int(n_samples * 0.05)),
        'dst_port': np.random.randint(1, 1023, int(n_samples * 0.05)),
        'label': 'Anomaly'
    })
    
    df = pd.concat([normal_data, bf_data, anom_data]).sample(frac=1).reset_index(drop=True)
    return df

def train_and_export():
    print("[*] Generating Mock Network Traffic Dataset...")
    df = generate_mock_data(10000)
    
    X = df[['payload_size', 'src_port', 'dst_port']]
    y = df['label']
    
    # 1. Train Supervised Model (Random Forest)
    print("\n[*] Training Supervised Model (Random Forest) for specific attacks...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    rf = RandomForestClassifier(n_estimators=50, random_state=42)
    rf.fit(X_train, y_train)
    
    predictions = rf.predict(X_test)
    print("Classification Report:")
    print(classification_report(y_test, predictions))
    
    # 2. Train Unsupervised Model (Isolation Forest) for Anomaly Detection
    # We train it mostly on Normal data so it learns regular patterns
    print("\n[*] Training Unsupervised Model (Isolation Forest) for Anomaly Detection (Weird Traffic)...")
    X_normal = df[df['label'] == 'Normal'][['payload_size', 'src_port', 'dst_port']]
    iso_forest = IsolationForest(contamination=0.01, random_state=42)
    iso_forest.fit(X_normal)
    print("Isolation Forest trained successfully.")
    
    # Export models
    if not os.path.exists('models'):
        os.makedirs('models')
        
    joblib.dump(rf, 'models/random_forest.joblib')
    joblib.dump(iso_forest, 'models/isolation_forest.joblib')
    print("\n[*] Models saved to 'models/' directory successfully.")

if __name__ == "__main__":
    train_and_export()
