# DNS Network Analyzer
Desktop DNS connectivity diagnostic tool for Windows and Linux. Version 0.1.0.

## Run
Python 3.11+ recommended.
```sh
python -m pip install -r requirements.txt
python app.py
```
Quick test uses the selected protocol and custom port. Provider scan uses standard ports and both configured targets; full scan uses the saved provider catalog. Edit fields and save to add custom providers. Encrypted queries verify certificates. DNS error responses (including NXDOMAIN and SERVFAIL) still demonstrate a DNS response, not successful resolution. A timeout alone is not proof of censorship. Hostname targets use the operating system resolver; use IP addresses for isolation. Provider capabilities are initial presets, not live verified. No automatic spoofing or leak verdicts are implemented.

## Build Windows executable
```sh
python -m pip install pyinstaller
python -m PyInstaller --noconfirm --onefile --windowed --name DNS-Network-Analyzer --add-data "providers.json;." --collect-all dns --collect-all aioquic app.py
```
The Windows workflow builds an artifact on manual dispatch. No telemetry is included. Exported reports contain target addresses and DNS queries; review before sharing.

## Roadmap
Continuous monitoring, controlled authoritative-server comparison, IPv6 presets, history persistence, and dedicated leak diagnostics.
