from flask import Flask, render_template, jsonify
import os
import json

app = Flask(__name__)

# Create alerts.log if it doesn't exist
if not os.path.exists('alerts.log'):
    open('alerts.log', 'w').close()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/alerts')
def get_alerts():
    """Reads the alerts from the JSON log file and returns them"""
    try:
        with open('alerts.log', 'r', encoding='utf-8') as f:
            lines = f.readlines()
            
        alerts = []
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
                
            try:
                alert_data = json.loads(line)
                # Assign a unique ID based on timestamp and ports for frontend logic
                alert_data['id'] = f"{alert_data['timestamp'].replace(' ','').replace(':','')}_{alert_data['src_port']}"
                alerts.append(alert_data)
            except json.JSONDecodeError:
                # Fallback for old logs
                alerts.append({
                    'id': 'unknown',
                    'timestamp': 'Unknown',
                    'reason': line.replace('[!] THREAT DETECTED:', ''),
                    'proto': 'N/A',
                    'src_ip': 'System',
                    'dst_ip': 'System',
                    'src_port': '0',
                    'dst_port': '0',
                    'payload_size': '0 Bytes',
                    'src_mac': 'FF:FF:FF:FF:FF:FF',
                    'dst_mac': 'FF:FF:FF:FF:FF:FF',
                    'src_location': 'Local',
                    'device_type': 'Unknown'
                })
                
        return jsonify({'status': 'success', 'data': alerts})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)})

if __name__ == '__main__':
    print("\n" + "*"*50)
    print("[*] Starting AI IDS Web Dashboard on http://127.0.0.1:8080")
    print("*"*50 + "\n")
    app.run(host='0.0.0.0', port=8080, debug=False)
