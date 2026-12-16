# ir-forensics-case

Incident response and forensics timeline reconstruction tool that normalizes multi-source logs into a chronological UTC attack chain and generates an executive + technical incident report.

## Usage
1. python3 src/reconstruct.py evidence/incident_logs.json
2. PYTHONPATH=. pytest -v
