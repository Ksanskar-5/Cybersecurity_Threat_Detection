# Cybersecurity Threat Detection System

An AI-powered **multi-vector cybersecurity threat detection** system with a modern GUI dashboard. Monitors live network traffic and detects phishing URLs, network intrusions, and known attack patterns in real time.

## Features

- **Live packet sniffing** with Scapy — TCP, UDP, ICMP supported
- **Network intrusion detection** using a trained ML model (CatBoost/XGBoost)
- **Phishing URL detection** using a CatBoost classifier
- **VirusTotal API integration** for file/URL scanning
- **Network attack simulator** (`simulator.py`) for testing
- **Modern GUI** using CustomTkinter (dark theme)
- **Structured logging** to `cyber_detection.log`

## Tech Stack

- **Python 3.x**
- **TensorFlow / Keras, PyTorch, scikit-learn, CatBoost**
- **Scapy** — packet capture
- **CustomTkinter** — modern GUI
- **Flask** — optional web interface
- **MediaPipe, OpenCV** — optional video analysis module
- **VirusTotal API**

## Installation

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

> **Note:** Packet sniffing requires root/admin privileges.

## Usage

```bash
# Run with GUI
sudo python main3.py

# Run attack simulator (for testing)
python simulator.py
```

## Configuration

Add a `.env` file with your VirusTotal API key:
```
VT_API_KEY=your_virustotal_api_key_here
```

## Project Structure

```
Cybersecurity_Threat_Detection/
├── main3.py            # Main detection engine + GUI
├── simulator.py        # Network attack simulator
├── phishing_model.pkl  # Trained phishing classifier
├── KNA/                # Network intrusion ML model files
├── phishing/           # Phishing detection module
├── virusTotal/         # VirusTotal API integration
├── hping/              # Network traffic tool configs
├── research paper/     # Accompanying research paper
├── requirements.txt
└── README.md
```

## Academic Context

ASEP 2 Project — AI-Powered Cybersecurity
