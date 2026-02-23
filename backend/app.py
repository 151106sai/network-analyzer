from flask import Flask, jsonify
from flask_cors import CORS
import threading
from sniffer import start_sniffing, captured_packets

app = Flask(__name__)
CORS(app)  # Allows our HTML frontend to talk to this server

# ─── ROUTES ───────────────────────────────────────────

@app.route("/")
def home():
    """Just a health check — visit this to confirm server is running"""
    return "✅ Network Analyzer API is running!"

@app.route("/packets")
def get_packets():
    """Returns all captured packets as JSON — our dashboard will call this"""
    return jsonify(captured_packets)

@app.route("/packets/threats")
def get_threats():
    """Returns only suspicious packets"""
    threats = [p for p in captured_packets if p["flag"] != "✅ Clean"]
    return jsonify(threats)

@app.route("/packets/stats")
def get_stats():
    """Returns summary statistics"""
    total = len(captured_packets)
    threats = len([p for p in captured_packets if p["flag"] != "✅ Clean"])
    
    # Count unique countries
    countries = set()
    for p in captured_packets:
        countries.add(p.get("src_country", "Unknown"))
        countries.add(p.get("dst_country", "Unknown"))
    
    # Count protocols
    protocols = {}
    for p in captured_packets:
        proto = p["protocol"]
        protocols[proto] = protocols.get(proto, 0) + 1
    
    return jsonify({
        "total_packets": total,
        "total_threats": threats,
        "unique_countries": len(countries),
        "protocols": protocols
    })

# ─── START SNIFFER IN BACKGROUND ──────────────────────

def run_sniffer():
    """Run sniffer in a separate thread so it doesn't block Flask"""
    start_sniffing(packet_count=200)  # Capture 200 packets

if __name__ == "__main__":
    # Start sniffer in background thread
    sniffer_thread = threading.Thread(target=run_sniffer)
    sniffer_thread.daemon = True  # Thread dies when main program exits
    sniffer_thread.start()
    
    print("🌐 Dashboard API running at http://localhost:5000")
    print("📦 Endpoints: /packets | /packets/threats | /packets/stats\n")
    
    app.run(debug=False, port=5000)