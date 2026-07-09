# 🛡️ Wireless Security Monitoring System

A Python desktop application for scanning nearby Wi-Fi networks, detecting security threats, and analyzing network traffic.

![Python](https://img.shields.io/badge/Python-3.x-blue) ![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey) ![GUI](https://img.shields.io/badge/GUI-Tkinter-green)

## Features

- **Wi-Fi Scanner** — detects all nearby wireless networks with SSID, BSSID, authentication type, and signal strength
- **Security Classification** — classifies each network as Secure, Insecure, or Unknown based on its encryption (WPA3, WPA2, WPA, WEP, Open)
- **Evil Twin / Fake Wi-Fi Detection** — flags networks sharing the same SSID but using different authentication types (possible evil twin attacks)
- **Best Network Suggestion** — scores and recommends the safest, strongest network to connect to
- **Traffic Analysis** — uses Tshark to detect unencrypted HTTP traffic (port 80) on your interface
- **Professional Dashboard UI** — dark-themed GUI built with Tkinter showing live stats, network table, and status indicators

## Screenshots

> <img width="950" height="548" alt="image" src="https://github.com/user-attachments/assets/cb344f52-507e-47c4-913f-58e96514f79b" />


## Requirements

- Windows OS
- Python 3.x
- [Wireshark / Tshark](https://www.wireshark.org/download.html) installed at `C:\Program Files\Wireshark\tshark.exe` (for traffic analysis)

## Installation

```bash
git clone https://github.com/your-username/wireless-security-monitor.git
cd wireless-security-monitor
```

No additional Python packages are required — only standard library modules (`tkinter`, `subprocess`, `datetime`).

## Usage

Run the application:

```bash
python wifi_gui.py
```

> Must be run with administrator privileges for accurate Wi-Fi scanning and traffic capture.

### Controls

| Button | Description |
|---|---|
| 🔍 Scan Networks | Scans nearby Wi-Fi networks and populates the table |
| 📡 Analyze Traffic | Captures 8 seconds of traffic and checks for HTTP (port 80) |
| 🏆 Suggest Best Network | Highlights the recommended network based on security and signal |

### Status Legend

| Color | Meaning |
|---|---|
| 🟢 Green | Secure (WPA2 / WPA3) |
| 🔴 Red | Insecure (Open / WEP) |
| 🟣 Purple | Suspicious (possible evil twin) |
| 🟠 Orange | Unknown encryption |

## Project Structure

```
├── wifi_gui.py       # Main GUI application
├── wifi_scanner.py   # Wi-Fi scanning, detection, and classification logic
└── README.md
```

## How It Works

- `scan_wifi()` runs `netsh wlan show networks mode=bssid` and parses the output
- `detect_fake_wifi()` groups networks by SSID and flags duplicates with mismatched authentication
- `classify_network()` assigns a security status and risk level per network
- `analyze_traffic()` calls Tshark to sniff traffic for unencrypted HTTP connections
- The GUI scores each network using security type and signal strength to suggest the best option

## Notes

- Traffic analysis requires Wireshark/Tshark to be installed
- The app uses interface index `1` by default for traffic capture — adjust in `wifi_scanner.py` if needed
- Only tested on Windows (uses `netsh` for scanning)

## License

MIT License
