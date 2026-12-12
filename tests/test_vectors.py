"""Tests for cross-implementation test vectors (v1.0).

Runs under pytest, or standalone: python tests/test_vectors.py
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agentcred.canonical import canonical  # noqa: E402
from agentcred.crypto import did_from_jwk, verify  # noqa: E402
from agentcred.vectors import generate_vectors, verify_vectors  # noqa: E402

ARTIFACT = Path(__file__).resolve().parents[1] / "vectors.json"


def test_generated_vectors_verify():
    problems = verify_vectors(generate_vectors())
    assert problems == [], problems


def test_committed_artifact_matches_implementation():
    """The drift detector: if canonicalization, signing, DID derivation, or
    record hashing ever change, this fails — wire format is frozen at 1.0."""
    committed = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    assert committed == generate_vectors(), (
        "vectors.json drifted from this implementation — regenerate or "
        "revert the wire-format change (see spec §12)"
    )
    assert verify_vectors(committed) == []


def test_vectors_are_deterministic():
    assert generate_vectors() == generate_vectors()


def test_independent_recomputation():
    """Re-derive values without the vector module's own helpers: DID rule
    (12 hex of SHA-256 over the raw public key) and signature validity."""
    vectors = generate_vectors()
    for case in vectors["signing"]:
        raw = __import__("base64").urlsafe_b64decode(
            case["public_jwk"]["x"] + "=" * (-len(case["public_jwk"]["x"]) % 4)
        )
        expected_did = "did:agentcred:" + __import__("hashlib").sha256(raw).hexdigest()[:12]
        assert case["did"] == expected_did
        verify(canonical(case["message"]), case["signature"],
               case["public_jwk"])  # raises on forgery


def test_tampered_vectors_are_caught():
    good = generate_vectors()

    bad = copy.deepcopy(good)
    bad["canonical"][0]["canonical"] = bad["canonical"][0]["canonical"].replace("1", "2")
    assert verify_vectors(bad)

    bad = copy.deepcopy(good)
    bad["signing"][0]["signature"] = "A" + bad["signing"][0]["signature"][1:]
    assert verify_vectors(bad)

    bad = copy.deepcopy(good)
    bad["signing"][1]["seed_hex"] = "00" * 32  # seed no longer derives the key
    assert verify_vectors(bad)

    bad = copy.deepcopy(good)
    bad["chain"]["records"][1]["entry"]["reason"] = "forged"
    assert verify_vectors(bad)

    bad = copy.deepcopy(good)
    bad["chain"]["records"][0]["prev"] = "f" * 64
    assert verify_vectors(bad)

    bad = copy.deepcopy(good)
    bad["format"] = "agentcred/test-vectors@0"
    assert verify_vectors(bad)

    # and a valid set reports no problems at all
    assert verify_vectors(copy.deepcopy(good)) == []


def test_did_from_jwk_matches_vector_rule():
    # sanity: the imported did_from_jwk agrees with the raw-key rule above
    case = generate_vectors()["signing"][0]
    assert did_from_jwk(case["public_jwk"]) == case["did"]


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except AssertionError as exc:
                failures += 1
                print(f"FAIL {name}: {exc}")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"FAIL {name}: {type(exc).__name__}: {exc}")
    sys.exit(1 if failures else 0)
