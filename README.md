# Post-Quantum Cryptography Readiness Scanner (Python)

[![CI](https://github.com/GetProjectsIdea/Post-Quantum-Cryptography-Readiness-Scanner-Python/actions/workflows/ci.yml/badge.svg)](https://github.com/GetProjectsIdea/Post-Quantum-Cryptography-Readiness-Scanner-Python/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

A **defensive, read-only** command-line tool that finds the quantum-vulnerable cryptography in
**your own** project: RSA, ECDSA/ECDH, Diffie-Hellman, DSA, plus legacy MD5, SHA-1, 3DES, RC4 and
TLS 1.0/1.1. It produces a **cryptographic bill of materials (CBOM)**, a 0-100 readiness score and an
ordered migration plan to the NIST post-quantum standards **ML-KEM (FIPS 203)** and **ML-DSA (FIPS 204)**.

Full step-by-step tutorial: **[Post-Quantum Cryptography Scanner in Python on GetProjects](https://getprojects.org/post-quantum-cryptography-scanner-python/)**

> "Inventory cryptographic dependencies" is the first action in the NSA's
> [December 2026 post-quantum advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
> This tool automates that step for a codebase.

## Features

- **Five detectors**
  - Python AST detector (resolves import aliases, reads RSA key sizes, never executes code):
    `cryptography`, PyCryptodome, `rsa`, `ecdsa`, `paramiko`, PyNaCl, `hashlib`, PyJWT, liboqs (`oqs`).
  - Source patterns for Java/Kotlin, JavaScript/TypeScript, Go, C#, PHP, C/OpenSSL and Rust.
  - Config detector: nginx/Apache TLS protocols, ciphers and groups, OpenSSH `KexAlgorithms`/`HostKey`,
    JWT `alg` settings in YAML/JSON/TOML/.env.
  - Dependency detector: `requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`.
  - Key material: X.509 certificates (algorithm, size, signature hash, expiry), public keys, OpenSSH keys and
    **private keys committed to the repo** (flagged as critical; contents are never loaded into reports).
- **Post-quantum aware**: recognises ML-KEM, ML-DSA, hybrid `X25519MLKEM768` and `mlkem768x25519-sha256`
  as good signals, not problems.
- **Reports**: terminal summary, Markdown, JSON, **CycloneDX 1.6 CBOM**, and **SARIF 2.1.0** for GitHub code scanning.
- **CI gate**: `--fail-on high` or `--min-score 80` makes the build fail until the migration is done.
- **Optional TLS check** of a server you own: protocol, cipher, certificate key and signature hash
  (refuses remote hosts unless you pass `--i-own-this-host`).
- 120+ offline pytest tests, CI on Python 3.10 to 3.13.

## Quick start

```bash
git clone https://github.com/GetProjectsIdea/Post-Quantum-Cryptography-Readiness-Scanner-Python.git
cd Post-Quantum-Cryptography-Readiness-Scanner-Python
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

pqc-scan scan examples/legacy-campus-portal        # the "before" picture
pqc-scan scan examples/pq-ready-service            # the "after" picture
pqc-scan scan /path/to/your/project -f markdown -o pqc-report.md
pytest -v
```

## Usage

```text
pqc-scan scan [PATH] [-f markdown|json|cyclonedx|sarif] [-o FILE]
                     [--fail-on info|low|medium|high|critical] [--min-score N]
                     [--min-confidence low|medium|high] [--ignore GLOB] [--no-color|--color]
pqc-scan tls HOST[:PORT] [--i-own-this-host] [--insecure] [--cafile CA.pem]
pqc-scan algorithms
```

Silence a reviewed line with a trailing comment: `hashlib.md5(data)  # pqc-scan: ignore`.

## Sample output

```text
PQC Readiness Scanner  v1.0.0  (read-only, defensive)
Scanned 11 files in examples/legacy-campus-portal
Readiness score: 0/100 grade F
Quantum-vulnerable 30 | deprecated 8 | weakened 1 | pq-safe 1

Top findings:
  CRITICAL RSA 1024-bit     app/old_backup.py:5  [python-ast]
  HIGH     RSA 2048-bit     app/auth.py:11  [python-ast]
  ...
Migration plan:
  1. RSA x17 -> ML-KEM-768 for encryption, ML-DSA-65 for signatures
  2. DH x2 -> ML-KEM-768 or hybrid X25519MLKEM768
  3. ECDH x4 -> ML-KEM-768 or hybrid X25519MLKEM768
```

![pqc-scan terminal report](docs/screenshots/post-quantum-cryptography-scanner-terminal-report.webp)

![Architecture](docs/screenshots/post-quantum-cryptography-scanner-architecture.webp)

![Migration map](docs/screenshots/post-quantum-cryptography-scanner-migration-map.webp)

Full sample reports are in [`samples/`](samples/), including a CycloneDX CBOM and a SARIF file.

## How the score works

Each finding costs points by severity (critical 25, high 8, medium 4, low 1; low-confidence hints count half).
Only the four worst hits per algorithm count, so a large codebase is not punished for size alone.
Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, otherwise F.

| Status | Meaning | Examples |
|---|---|---|
| vulnerable | Broken by Shor's algorithm on a large quantum computer | RSA, ECDSA, ECDH, DH, DSA, Ed25519, X25519 |
| deprecated | Weak today, no quantum computer needed | MD5, SHA-1, 3DES, RC4, TLS 1.0/1.1 |
| weakened | Grover's algorithm halves strength; use bigger parameters | AES-128, TLS 1.2 (no PQ key exchange) |
| pq-safe | Quantum-resistant at current parameters | ML-KEM, ML-DSA, SLH-DSA, AES-256, SHA-384, TLS 1.3 hybrid |

## Use it in GitHub Actions

```yaml
- run: pip install git+https://github.com/GetProjectsIdea/Post-Quantum-Cryptography-Readiness-Scanner-Python.git
- run: pqc-scan scan . -f sarif -o pqc.sarif --fail-on critical
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: pqc.sarif
```

## Project structure

```text
pqc_scanner/
  cli.py            command line (scan, tls, algorithms)
  scanner.py        walks the folder and runs every detector
  walker.py         safe file walking (no symlinks, skips vendored/binary/huge files)
  knowledge.py      algorithm knowledge base: status, severity, replacement
  models.py         Finding dataclass with evidence redaction
  report.py         score, migration plan, Markdown/JSON/CycloneDX/SARIF writers
  tls_probe.py      optional TLS handshake check for servers you own
  detectors/        python_ast, source_regex, config, deps, keys
examples/           legacy-campus-portal (before) and pq-ready-service (after)
samples/            generated reports
tests/              pytest suite (offline; the TLS test uses a local server)
```

## Safe use

- This is an **inventory** tool. It only reads files and never modifies, exploits or decrypts anything.
- Private keys are detected by their PEM header and algorithm identifier; their contents never appear in output.
  If the scanner finds one, remove it from the repository and **rotate** the key.
- Only run `pqc-scan tls` against servers you own or administer.
- A clean report does not prove a system is quantum-safe. Libraries, OS and hardware crypto also matter.

## References

- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), August 2024: https://csrc.nist.gov/projects/post-quantum-cryptography
- NIST IR 8547 (transition to post-quantum cryptography standards): https://csrc.nist.gov/pubs/ir/8547/ipd
- NSA press release, 2 December 2026: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- Cloudflare, "Post-quantum cryptography is still safe", 1 December 2026: https://blog.cloudflare.com/pq-is-still-safe
- CycloneDX CBOM guide: https://cyclonedx.org/capabilities/cbom/

## License

MIT © 2026 Pardeep Patel / [GetProjects](https://getprojects.org/)
