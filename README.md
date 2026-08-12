# Real-Time Network Traffic Classifier (Phase 1)

An end-to-end Machine Learning pipeline built in Python using Scapy, Pandas, and Scikit-Learn to capture live network packets, extract 5-tuple statistical flow metrics, and classify traffic in real time.

---

## 📁 Repository Structure

```text
├── collect.py              # Captures raw socket payloads and saves raw flow streams
├── sniffer.py              # Low-level network interface sniffing module
├── flow.py                 # Parses IPv4/IPv6 packet headers & computes 12 statistical flow features
├── train.py                # Trains, evaluates, and exports the Random Forest classifier
├── live.py                 # Live batch classification pipeline
├── traffic_classifier.pkl  # Trained Random Forest model binary
├── requirements.txt        # Python dependency declarations
└── .gitignore              # Ignores virtualenvs, raw CSV exports, and test scripts
```
## Engineering Highlights: 
Non-Blocking Batch Sampling: Implements 5-second windowed sampling (sniff(timeout=5)) to bypass the Python Global Interpreter Lock (GIL) and prevent thread deadlocks on Npcap/Windows network adapters.

Dual IPv4 & IPv6 Support: Dynamically parses modern IPv6 traffic (such as YouTube over HTTPS/QUIC) alongside standard IPv4 packets without dropping non-standard Ethernet frames.

DASH Burst Feature Engineering: Computes inter-packet arrival times and packet volume density to distinguish dynamic video buffering bursts from standard HTTP web browsing.

## Prerequisites
Python 3.8+

## Npcap Driver (Windows): Download and install Npcap.

## Crucial: Ensure you check the box "Install Npcap in WinPcap API-compatible Mode" during installation.

## Installation
1) Clone the repository:
git clone [https://github.com/Amoghpin06/network-traffic-classifier.git](https://github.com/Amoghpin06/network-traffic-classifier.git)
cd network-traffic-classifier

2) Install dependencies:
   pip install -r requirements.txt

## How to Run
1. Real-Time Traffic Classification
Open an Administrator Command Prompt (or elevated terminal) and run:
python -u live.py

2. Retrain the Model
To re-train the Random Forest classifier on fresh packet datasets:

python train.py

## ML Pipeline Architecture:
[ Raw Network Packets ] 
         │
         ▼
[ Header Parsing (IPv4/IPv6) ]
         │
         ▼
[ 5-Tuple Flow Aggregation ] ──► (Feature Extraction: Packet Lengths, IAT, Density)
         │
         ▼
[ Random Forest Model (.pkl) ] 
         │
         ▼
[ Live Class Output ] ──► (e.g., YouTube / Web Browsing / Streaming)
