# Legacy campus portal (demo target)

A small, made-up student portal used to demonstrate `pqc-scan`. It deliberately uses
classical cryptography (RSA, ECDSA, Diffie-Hellman, MD5, SHA-1, TLS 1.0) so the scanner has
something to inventory. It contains **no private keys** and nothing here is used in production.

```bash
pqc-scan scan examples/legacy-campus-portal
```
