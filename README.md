# AI Intrusion Detection System (IDS) Engine 🛡️

A real-time, AI-powered Intrusion Detection System that monitors network traffic and detects both **Known Attacks (Brute Force)** and **Unknown Anomalies (Weird Traffic)** using Machine Learning. It features a beautiful, dark-mode Web Dashboard to visualize threats dynamically.

## 🚀 Features
- **Real-Time Packet Sniffing** (requires Npcap on Windows).
- **Machine Learning Engine**: 
  - `Random Forest` for Supervised attack detection.
  - `Isolation Forest` for Unsupervised anomaly detection.
- **Mock Simulator**: Includes a built-in mock traffic generator `mock_sniffer.py` to test the Web UI without needing live network packet drivers.
- **Glassmorphism Web Dashboard**: Live updating UI containing source IPs, MAC addresses, Geo-Locations, Device Fingerprints, and Action Simulation buttons.

## ⚙️ Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/allam1111/Attaack-Monitoring.git
   cd Attaack-Monitoring
   ```

2. **Create a virtual environment:**
   ```bash
   python -m venv venv
   ```

3. **Activate the virtual environment:**
   - On Windows: `.\venv\Scripts\activate`
   - On Linux/Mac: `source venv/bin/activate`

4. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## 🎮 How to Run (Testing Mode - Recommended)

To test the system immediately without installing network drivers, use the **Mock Sniffer**:

1. Open a terminal and start the Mock Traffic Generator:
   ```bash
   python mock_sniffer.py
   ```
2. Open a *second* terminal and start the Web Dashboard:
   ```bash
   python app.py
   ```
3. Visit [http://127.0.0.1:8080](http://127.0.0.1:8080) in your browser.

## 🛡️ How to Run (Live Network Mode)
*Note: Ensure you have Npcap (Windows) or libpcap (Linux) installed.*

1. Train the initial models (or use the pre-trained ones in `models/`):
   ```bash
   python train_model.py
   ```
2. Start the Live Network Engine (Requires Administrator/Root privileges):
   ```bash
   python main.py
   ```
3. Start the Web Dashboard in a separate terminal:
   ```bash
   python app.py
   ```

## 📂 Project Structure
- `app.py`: Flask Web Server API.
- `main.py`: The core live packet sniffer and ML prediction engine.
- `mock_sniffer.py`: Simulated traffic engine for testing.
- `train_model.py`: Script to generate and train the Random Forest & Isolation Forest models.
- `templates/index.html`: The frontend Dashboard UI.
- `models/`: Folder containing the exported ML Models (`*.joblib`).
