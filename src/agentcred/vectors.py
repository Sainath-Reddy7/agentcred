"""Cross-implementation test vectors (v1.0) — the protocol's compliance kit.

The wire format (canonical JSON §7, Ed25519 detached signatures, DID
derivation, record hashing §8) is frozen at 1.0: any conforming
implementation, in any language, must reproduce these exact values.

Every value is deterministic: Ed25519 signing is deterministic (RFC 8032),
so fixed seeds yield fixed signatures forever.

    from agentcred.vectors import generate_vectors, verify_vectors
    verify_vectors(generate_vectors())          # == [] on a conforming build
    agentcred vectors                           # print the vector set (JSON)
    agentcred vectors --check vectors.json      # audit a vector file

The committed artifact lives at the repo root as `vectors.json`.
"""

from __future__ import annotations

from hashlib import sha256

import nacl.signing

from .canonical import canonical
from .crypto import _b64u, did_from_jwk, public_jwk, sign, verify
from .log import GENESIS, record_hash

VECTOR_FORMAT = "agentcred/test-vectors@1"

# (name, value) — the encoding rules each case pins down.
CANONICAL_CASES: list[tuple[str, object]] = [
    ("key_sort", {"zebra": 1, "apple": 2, "mango": 3}),
    ("nested_compact", {"outer": {"inner": [{"id": 7}, {"id": 8}],
                                 "flag": True}, "tail": None}),
    ("unicode_preserved", {"agent": "Zoë-βot", "kanji": "身元",
                           "clef": "𝄞"}),
    ("string_escapes", {"line": "a\nb\tc\"d\\e", "nul": "\x00"}),
    ("number_forms", {"int": 42, "neg": -7, "float": 0.1,
                      "integral_float": 1.0, "exp": 1e30}),
    ("empty_containers", {"obj": {}, "arr": []}),
    ("literals", [True, False, None]),
]

# Fixed seeds → fixed keypairs. Never use these keys for anything real.
_SIGNING_CASES = [
    ("zero_ascending", bytes(range(32)), {
        "id": "att_vector000001",
        "agent": "did:agentcred:deadbeefcafe",
        "attester": "did:agentcred:0123456789ab",
        "type": "task_completed",
        "signed_at": "2026-12-12T00:00:00Z",
        "payload": {"value_usd": 125.5, "sku": "📖-parse"},
    }),
    ("sha256_derived", sha256(b"agentcred test vector seed 2").digest(), {
        "kind": "dispute.opened",
        "id": "dsp_vector000001",
        "target": "att_vector000001",
        "agent": "did:agentcred:deadbeefcafe",
        "opened_by": "did:agentcred:0123456789ab",
        "reason": "quality",
        "opened_at": "2026-12-12T00:00:01Z",
        "arbiter": None,
    }),
    ("sha256_derived2", sha256(b"agentcred test vector seed 3").digest(), {
        "kind": "deal.settled",
        "deal": "deal_vector000001",
        "settlement": "att_vector000001",
        "settled_by": "did:agentcred:deadbeefcafe",
        "settled_at": "2026-12-12T00:00:02Z",
    }),
]


def generate_vectors() -> dict:
    """Build the full vector set fresh from the primitives."""
    canonical_vectors = []
    for name, value in CANONICAL_CASES:
        encoded = canonical(value)
        canonical_vectors.append({
            "name": name,
            "input": value,
            "canonical": encoded.decode("utf-8"),
            "sha256": sha256(encoded).hexdigest(),
        })

    signing_vectors = []
    for name, seed, message in _SIGNING_CASES:
        jwk = public_jwk(nacl.signing.SigningKey(seed))
        message_bytes = canonical(message)
        signature = sign(message_bytes, jwk | {"d": _b64u(seed)})
        signing_vectors.append({
            "name": name,
            "seed_hex": seed.hex(),
            "public_jwk": jwk,
            "did": did_from_jwk(jwk),
            "message": message,
            "message_canonical": message_bytes.decode("utf-8"),
            "signature": signature,
        })

    # chain entries mirror real record shapes: the attestation entry even
    # carries the signature recorded above, so the artifact is self-consistent
    att, dsp, deal = (case["message"] for case in signing_vectors)
    entries = [
        att | {"kind": "attestation",
               "signature": signing_vectors[0]["signature"]},
        dsp | {"signatures": [signing_vectors[1]["signature"]]},
        deal | {"signature": signing_vectors[2]["signature"]},
    ]
    records = []
    prev = GENESIS
    for index, entry in enumerate(entries):
        digest = record_hash(index, prev, entry)
        records.append({"index": index, "prev": prev, "entry": entry,
                        "hash": digest})
        prev = digest

    return {
        "format": VECTOR_FORMAT,
        "canonical": canonical_vectors,
        "signing": signing_vectors,
        "chain": {"genesis": GENESIS, "records": records},
    }


def verify_vectors(vectors: dict) -> list[str]:
    """Recompute every recorded value with this implementation.

    Returns a list of problems — empty iff this build reproduces the
    vector set exactly. Any non-empty result means wire-format drift.
    """
    problems: list[str] = []
    if vectors.get("format") != VECTOR_FORMAT:
        problems.append(f"format: expected {VECTOR_FORMAT!r}, "
                        f"got {vectors.get('format')!r}")

    for case in vectors.get("canonical", []):
        name = case.get("name", "?")
        encoded = canonical(case.get("input"))
        if encoded.decode("utf-8") != case.get("canonical"):
            problems.append(f"canonical/{name}: encoding differs")
        if sha256(encoded).hexdigest() != case.get("sha256"):
            problems.append(f"canonical/{name}: sha256 differs")

    for case in vectors.get("signing", []):
        name = case.get("name", "?")
        seed = bytes.fromhex(case["seed_hex"])
        jwk = public_jwk(nacl.signing.SigningKey(seed))
        if jwk != case.get("public_jwk"):
            problems.append(f"signing/{name}: seed does not derive the "
                            f"recorded public key")
        if did_from_jwk(jwk) != case.get("did"):
            problems.append(f"signing/{name}: DID derivation differs")
        message_bytes = canonical(case.get("message"))
        if message_bytes.decode("utf-8") != case.get("message_canonical"):
            problems.append(f"signing/{name}: message canonical form differs")
        if sign(message_bytes, jwk | {"d": _b64u(seed)}) != case.get("signature"):
            problems.append(f"signing/{name}: signature is not what this "
                            f"implementation produces")
        try:
            verify(message_bytes, case["signature"], jwk)
        except Exception:  # noqa: BLE001 — the checker reports, never raises
            problems.append(f"signing/{name}: recorded signature fails "
                            f"verification")

    chain = vectors.get("chain", {})
    prev = chain.get("genesis")
    if prev != GENESIS:
        problems.append(f"chain: genesis must be {GENESIS!r}")
    for expected_index, record in enumerate(chain.get("records", [])):
        label = f"chain/{record.get('index', expected_index)}"
        if record.get("index") != expected_index:
            problems.append(f"{label}: out of order")
        if record.get("prev") != prev:
            problems.append(f"{label}: broken link to predecessor")
        digest = record_hash(record.get("index", 0), record.get("prev", ""),
                             record.get("entry", {}))
        if record.get("hash") != digest:
            problems.append(f"{label}: entry/hash mismatch")
        prev = record.get("hash")

    return problems


__all__ = ["VECTOR_FORMAT", "generate_vectors", "verify_vectors"]
