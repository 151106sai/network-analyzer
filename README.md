# Network Packet Analyzer

A real-time network packet capturing and threat detection tool built as a BCA Final Year Project. Captures live network traffic, performs GeoIP lookups, detects suspicious activity, and visualizes everything on a sleek web dashboard.
# Preview

-> Live dashboard showing real-time packet feed with GeoIP, protocol breakdown, threat detection and IP lookup modal.



# Features

 Live Packet Capture — Captures real-time network traffic using Scapy
 GeoIP Lookup — Identifies the country, city, ISP and organization of every IP
 Threat Detection — Flags SYN scans and high frequency IPs automatically
 Live Dashboard — Auto-refreshing web UI with stats, protocol breakdown and packet feed
 IP Lookup Modal — Click any IP to get full location details + Google Maps link
 REST API — Flask backend exposes packet data as JSON endpoints

# Project Structure
network-analyzer/
│
├── backend/
│   ├── sniffer.py        # Packet capture engine (Scapy)
│   ├── analyzer.py       # GeoIP lookup + threat detection
│   └── app.py            # Flask REST API server
│
├── frontend/
│   ├── index.html        # Dashboard (HTML + CSS + JS)
│
├── database/
│   └── packets.db        # SQLite log (auto-created)
│
└── README.md
```

---

# Tech Stack

| Layer | Technology |
|---|---|
| Packet Capture | Python, Scapy |
| Backend API | Python, Flask, Flask-CORS |
| GeoIP Service | ip-api.com (free, no key needed) |
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Database | SQLite |
| OS Support | Windows (with Npcap), Linux |

 Installation & Setup

 1. Prerequisites

- Python 3.10+
- [Npcap](https://npcap.com) — Windows only, install with *WinPcap API-compatible mode* checked

 2. Clone the repository

```bash
git clone https://github.com/151106sai/network-analyzer.git
cd network-analyzer
```

# 3. Install dependencies

```bash
pip install scapy flask flask-cors requests
```

### 4. Run the backend

-> Must be run as **Administrator** (Windows) or **sudo** (Linux) for packet capture to work

```bash
python backend/app.py
```

### 5. Open the dashboard

Simply open `frontend/index.html` in your browser.

---

# API Endpoints

| Endpoint | Description |
|---|---|
| `GET /` | Health check |
| `GET /packets` | All captured packets as JSON |
| `GET /packets/threats` | Only suspicious/flagged packets |
| `GET /packets/stats` | Summary stats (total, threats, countries, protocols) |

---

## 🔍 Threat Detection Logic

| Flag | Meaning |
|---|---|
| ✅ Clean | Normal packet, no issues |
| ⚠️ SYN Scan Detected | TCP packet with only SYN flag set — possible port scan |
| 🚨 High Frequency IP | Same source IP appeared 20+ times — possible flood or scan |

---

## 🧪 Tested Scenarios

- ✅ Normal browsing traffic
- ✅ VPN traffic (all routed through single IP — tunnel visible)
- ✅ Microsoft Azure background connections
- ✅ Multicast and local network packets

---

## 📚 What I Learned

- How network packets are structured (IP, TCP, UDP, ICMP layers)
- How GeoIP resolution works
- How VPNs hide real destination IPs inside encrypted tunnels
- Building REST APIs with Flask
- Connecting a Python backend to a live web frontend

---

## ⚠️ Disclaimer

This tool is built for **educational purposes only**. Only use it to monitor your own network. Capturing packets on networks you do not own or have permission to monitor is illegal.

---

## 👨‍💻 Author

**Sai Mokshagna A**
BCA Final Year — [KLE Technological Univsersity]
[https://github.com/151106sai]

---

## 📄 License

MIT License — free to use and modify for educational purposes.