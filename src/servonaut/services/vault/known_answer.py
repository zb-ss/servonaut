"""The answer the newer vault format's library check expects.

A library can agree with itself and still build the hybrid KEM differently from
every other client.  These values pin it: the public keys that a fixed seed
must give, and a value sealed to that key by an independent implementation,
the Go program under ``tests/tools``, which the library must open.
"""

from __future__ import annotations

import base64


# The private key of the MLKEM1024-P384 test values in draft-ietf-hpke-pq-05.
SEED = bytes.fromhex("0ba4a1ff718a4444da0016d59f449e28d8abdeac107ee105e5ac0dc1e8219b37")
INFO = b"svn-v2 known answer"
PLAINTEXT = b"known"
KEM_PUBLIC_KEY_SHA256 = "2fa438cda8bdfa993e8286a31a3c7d90766dacd114131cd5dfecf466eab936e3"
DSA_PUBLIC_KEY_SHA256 = "1bf1214a8269d9b5c866e5e129baed670e92b00f9fc4cfa3208f9c15dff58645"
SEALED = base64.b64decode(
    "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"
)
