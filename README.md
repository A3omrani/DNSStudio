# DNSStudio
Desktop DNS connectivity diagnostic tool for Windows and Linux. Version 0.1.1.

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
python -m PyInstaller --noconfirm --onefile --windowed --name DNSStudio --add-data "providers.json;." --collect-all dns --collect-all aioquic app.py
```
The Windows workflow builds on pushes and pull requests to main, and on manual dispatch. No telemetry is included. Exported reports contain target addresses and DNS queries; review before sharing.

## Roadmap
Continuous monitoring, controlled authoritative-server comparison, IPv6 presets, history persistence, and dedicated leak diagnostics.

## Automated builds and releases
[Windows builds](https://github.com/A3omrani/DNSStudio/actions/workflows/windows.yml) · [Downloads](https://github.com/A3omrani/DNSStudio/releases)

Every push or pull request to main runs offline unit tests and builds a Windows executable. Successful main builds publish a release for the version in `VERSION` if it does not already exist. Existing releases are never replaced automatically. Update VERSION and CHANGELOG.md together for each future release. SHA256SUMS.txt is included with releases. Builds are unsigned; tests do not establish live network or hardware compatibility.

## Diagnostics and privacy
Use Stop scan to cancel queued requests; active requests finish first. Hostname resolution depends on the OS and can outlast the DNS query timeout. Appearance preferences are saved locally. Provider scan uses the selected catalog's declared protocols; custom providers can use all six protocols. The build pipeline includes a packaged GUI startup smoke test. No live DNS connectivity or censorship claims are made by offline tests.

<!-- ui-design-concept -->
## UI design concept (illustration)

![AI-generated design concept, not an actual screenshot](docs/design-concepts/ui-concept.png)

This is an AI-generated design exploration with illustrative data and possible future features, not a screenshot or evidence of live testing. See the documentation above for current capabilities and limitations.
