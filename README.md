# Diva

Personal security-testing tool for my own products.

- Only scans hostnames listed in `allowlist.txt` (exact match).
- Every target passes through `scope.py` before any request is sent.
- `runner.py` runs Nuclei (rate-limited, time-limited) and writes a JSON file and a plain-language text report to `results/`.

## Run

Install Nuclei from projectdiscovery.io, then:

```bash
python runner.py destiny.com
```
