# Post-Quantum Cryptography Readiness Report

- **Scanned:** `examples/legacy-campus-portal` (11 files) at 2026-12-03T04:55:48+00:00
- **Readiness score:** **0/100 (grade F)**
- **Quantum-vulnerable:** 30 · **Deprecated today:** 8 · **Weakened:** 1 · **PQ-safe:** 1
- **Post-quantum signals found:** SHA-384

## Migration plan (do these in order)

| Step | Algorithm | Status | Severity | Uses | Replace with |
|---|---|---|---|---|---|
| 1 | RSA | vulnerable | critical | 17 | Key transport: ML-KEM-768 (FIPS 203), or hybrid X25519MLKEM768 in TLS 1.3; ML-KEM-1024 for CNSA 2.0. Signatures: ML-DSA-65 (FIPS 204); ML-DSA-87 for CNSA 2.0; SLH-DSA (FIPS 205) or LMS/XMSS for firmware signing |
| 2 | DH | vulnerable | high | 2 | ML-KEM-768 (FIPS 203), or hybrid X25519MLKEM768 in TLS 1.3; ML-KEM-1024 for CNSA 2.0 |
| 3 | ECDH | vulnerable | high | 4 | ML-KEM-768 (FIPS 203), or hybrid X25519MLKEM768 in TLS 1.3; ML-KEM-1024 for CNSA 2.0 |
| 4 | X25519 | vulnerable | medium | 1 | Hybrid X25519MLKEM768 (keeps X25519 and adds ML-KEM) |
| 5 | ECDSA | vulnerable | high | 5 | ML-DSA-65 (FIPS 204); ML-DSA-87 for CNSA 2.0; SLH-DSA (FIPS 205) or LMS/XMSS for firmware signing |
| 6 | EdDSA | vulnerable | medium | 1 | ML-DSA-65 (FIPS 204); ML-DSA-87 for CNSA 2.0; SLH-DSA (FIPS 205) or LMS/XMSS for firmware signing |
| 7 | TLS1.0 | deprecated | high | 1 | TLS 1.3 |
| 8 | TLS1.1 | deprecated | high | 1 | TLS 1.3 |
| 9 | TLS1.2 | weakened | low | 1 | TLS 1.3 with post-quantum hybrid groups |
| 10 | MD5 | deprecated | high | 2 | SHA-256 or SHA-384 (SHA3-256 also fine) |
| 11 | SHA-1 | deprecated | medium | 2 | SHA-256 or SHA-384 |
| 12 | 3DES | deprecated | medium | 2 | AES-256-GCM |

## Cryptographic inventory (CBOM)

| Severity | Algorithm | Size | File:line | Detector | Evidence |
|---|---|---|---|---|---|
| critical | RSA | 1024 | `app/old_backup.py:5` | python-ast | `ADMIN_KEY = RSA.generate(1024)` |
| high | RSA | 2048 | `app/auth.py:11` | python-ast | `return rsa.generate_private_key(public_exponent=65537, key_size=2048)` |
| high | RSA |  | `app/auth.py:15` | python-ast | `return jwt.encode({"sub": roll_no}, private_key, algorithm="RS256")` |
| high | RSA |  | `app/auth.py:19` | python-ast | `return jwt.decode(token, public_key, algorithms=["RS256"])` |
| high | RSA |  | `app/auth.py:23` | python-ast | `return public_key.encrypt(marks, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))` |
| high | ECDSA |  | `app/auth.py:27` | python-ast | `return ec.generate_private_key(ec.SECP256R1())` |
| high | MD5 |  | `app/auth.py:31` | python-ast | `return hashlib.md5(password.encode()).hexdigest()` |
| high | RSA |  | `app/requirements.txt:5` | dependency | `rsa==4.9` |
| high | RSA | 2048 | `certs/portal.crt:1` | certificate | `certificate CN=portal.example.edu` |
| high | RSA | 3072 | `deploy/authorized_keys:2` | ssh-public-key | `ssh-rsa` |
| high | ECDSA |  | `deploy/config.yaml:2` | config-jwt | `jwt_algorithm: ES256` |
| high | RSA |  | `deploy/config.yaml:5` | config-key | `key_type: RSA` |
| high | RSA | 2048 | `deploy/config.yaml:6` | config-key | `rsa_key_size: 2048` |
| high | TLS1.0 |  | `deploy/nginx.conf:6` | config-tls | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` |
| high | TLS1.1 |  | `deploy/nginx.conf:6` | config-tls | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` |
| high | DH |  | `deploy/nginx.conf:7` | config-tls | `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA:DES-CBC3-SHA;` |
| high | ECDH |  | `deploy/nginx.conf:7` | config-tls | `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA:DES-CBC3-SHA;` |
| high | ECDH |  | `deploy/nginx.conf:8` | config-tls | `ssl_ecdh_curve prime256v1;` |
| high | RSA |  | `deploy/sshd_config:2` | config-ssh | `HostKey /etc/ssh/ssh_host_rsa_key` |
| high | ECDSA |  | `deploy/sshd_config:3` | config-ssh | `HostKey /etc/ssh/ssh_host_ecdsa_key` |
| high | DH |  | `deploy/sshd_config:4` | config-ssh | `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256` |
| high | ECDH |  | `deploy/sshd_config:4` | config-ssh | `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256` |
| high | RSA | 3072 | `services/fees/FeeSigner.java:6` | source-pattern | `KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");` |
| high | ECDSA |  | `services/fees/FeeSigner.java:12` | source-pattern | `Signature s = Signature.getInstance("SHA256withECDSA");` |
| high | RSA | 2048 | `services/notify/index.js:4` | source-pattern | `const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });` |
| high | ECDH |  | `services/notify/index.js:5` | source-pattern | `const ecdh = crypto.createECDH('prime256v1');` |
| high | MD5 |  | `services/notify/index.js:8` | source-pattern | `return crypto.createHash('md5').update(text).digest('hex');` |
| high | RSA |  | `services/notify/package.json:6` | dependency | `"node-rsa": "^1.1.1",` |
| high | ECDSA |  | `services/notify/package.json:7` | dependency | `"elliptic": "^6.5.7"` |
| medium | SHA-1 |  | `app/auth.py:35` | python-ast | `return hashlib.sha1(data).hexdigest()` |
| medium | 3DES |  | `app/old_backup.py:9` | python-ast | `return DES3.new(key, DES3.MODE_CBC, iv).encrypt(blob)` |
| medium | EdDSA |  | `deploy/authorized_keys:1` | ssh-public-key | `ssh-ed25519` |
| medium | 3DES |  | `deploy/nginx.conf:7` | config-tls | `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA:DES-CBC3-SHA;` |
| medium | X25519 |  | `deploy/sshd_config:4` | config-ssh | `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256` |
| medium | SHA-1 |  | `services/fees/FeeSigner.java:19` | source-pattern | `return MessageDigest.getInstance("SHA-1").digest(data);` |
| low | RSA |  | `app/requirements.txt:2` | dependency | `pyjwt[crypto]==2.9.0` |
| low | RSA |  | `app/requirements.txt:4` | dependency | `pycryptodome==3.20.0` |
| low | TLS1.2 |  | `deploy/nginx.conf:6` | config-tls | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` |
| low | RSA |  | `services/notify/package.json:5` | dependency | `"jsonwebtoken": "^9.0.2",` |
| info | SHA-384 |  | `app/auth.py:39` | python-ast | `return hashlib.sha384(data).hexdigest()` |

> Defensive inventory only. Nothing was modified, and private key contents are never printed.
