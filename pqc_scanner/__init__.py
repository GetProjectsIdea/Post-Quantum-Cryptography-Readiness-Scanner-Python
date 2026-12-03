"""PQC Readiness Scanner: a defensive, read-only inventory of quantum-vulnerable cryptography.

The scanner only reads files in a folder you point it at (and, optionally, inspects the
TLS handshake of a host you own). It never modifies files, never exploits anything and
never prints secret key material.
"""

__version__ = "1.0.0"
