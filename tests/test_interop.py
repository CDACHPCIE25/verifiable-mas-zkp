"""Pytest suite for canonical envelope, ECDSA signatures, 4x4 protocol adapters, and downgrade rejections."""

from __future__ import annotations

import json
import os
import sys
import time
import pytest
from eth_account import Account
from fastapi.testclient import TestClient

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

from interop.adapters import (
    CapabilityMatrix,
    IncompatibleProtocolError,
    get_adapter,
)
from interop.envelope import (
    MessageEnvelope,
    ProtocolName,
    canonical_digest_hex,
    sign_envelope,
    verify_envelope_signature,
)
from interop.gateway import create_app

PROTOCOLS: tuple[ProtocolName, ...] = ("mcp", "a2a", "acp", "anp")

# Deterministic ephemeral test key (never used on mainnet/testnet)
TEST_PRIVATE_KEY = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"


def _load_small_commitments() -> tuple[str, str, str]:
    input_path = os.path.join(REPO_ROOT, "build", "small", "input.json")
    if os.path.exists(input_path):
        data = json.loads(open(input_path, encoding="utf-8").read())
        return data["c_theta"], data["c_x"], data["c_y"]
    return ("111111", "222222", "333333")


def _make_signed_envelope(
    source_protocol: ProtocolName = "mcp",
    target_protocol: ProtocolName = "a2a",
    nonce: int = 1,
    expiry_offset_s: int = 3600,
) -> MessageEnvelope:
    c_theta, c_x, c_y = _load_small_commitments()
    acct = Account.from_key(TEST_PRIVATE_KEY)
    now = int(time.time())
    env = MessageEnvelope(
        message_id=f"msg-{source_protocol}-{target_protocol}-{nonce}",
        correlation_id=f"corr-{nonce}",
        agent_id="agent-alpha-01",
        recipient_id="agent-beta-02",
        task_id=1000 + nonce,
        nonce=nonce,
        created_at=now,
        expiry=now + expiry_offset_s,
        source_protocol=source_protocol,
        target_protocol=target_protocol,
        protocol_version="2026-07-28",
        capability="mlp_small_inference",
        payload={"input_scale": 256, "tier": "small"},
        model_id="mlp-small-v1",
        model_version=1,
        circuit_id="mlp-small-v1",
        model_commitment=c_theta,
        input_commitment=c_x,
        output_commitment=c_y,
        proof_ref="ipfs://bafy-small-groth16-proof",
        verification_status="verified",
        tx_ref="0xlocalhardhattx",
        signer_address=acct.address,
    )
    return sign_envelope(env, TEST_PRIVATE_KEY)


def test_ecdsa_signature_survives_canonical_roundtrip() -> None:
    env = _make_signed_envelope("mcp", "a2a", nonce=42)
    assert verify_envelope_signature(env)

    # Tampering model_commitment invalidates ECDSA signature
    tampered = env.model_copy(update={"model_commitment": "999999999"})
    assert not verify_envelope_signature(tampered)


@pytest.mark.parametrize("src", PROTOCOLS)
@pytest.mark.parametrize("dst", PROTOCOLS)
def test_all_pairwise_protocol_translations(
    src: ProtocolName, dst: ProtocolName
) -> None:
    client = TestClient(create_app(enforce_replay=True))
    env = _make_signed_envelope(source_protocol=src, target_protocol=dst, nonce=101)
    wire_in = get_adapter(src).to_wire(env)

    resp = client.post(
        "/translate",
        json={
            "source_protocol": src,
            "target_protocol": dst,
            "message": wire_in,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "translated"
    assert body["canonical_digest"] == canonical_digest_hex(env)

    # Re-parse target wire message and verify security metadata + ECDSA signature remain intact
    roundtrip = get_adapter(dst).from_wire(body["translated_message"], target_protocol=dst)
    assert roundtrip.agent_id == env.agent_id
    assert roundtrip.task_id == env.task_id
    assert roundtrip.nonce == env.nonce
    assert roundtrip.expiry == env.expiry
    assert roundtrip.model_commitment == env.model_commitment
    assert roundtrip.input_commitment == env.input_commitment
    assert roundtrip.output_commitment == env.output_commitment
    assert roundtrip.proof_ref == env.proof_ref
    assert roundtrip.payload == env.payload
    assert verify_envelope_signature(roundtrip)


def test_capability_matrix_rejects_unsafe_downgrade() -> None:
    matrix = CapabilityMatrix()
    env = _make_signed_envelope("a2a", "acp", nonce=202)
    with pytest.raises(IncompatibleProtocolError):
        matrix.assert_compatible(env, "acp", target_version="restricted-legacy")

    client = TestClient(create_app())
    wire_in = get_adapter("a2a").to_wire(env)
    resp = client.post(
        "/translate",
        json={
            "source_protocol": "a2a",
            "target_protocol": "acp",
            "target_version": "restricted-legacy",
            "message": wire_in,
        },
    )
    assert resp.status_code == 422
    assert "Rejected unsafe translation" in resp.json()["detail"]


def test_rejects_missing_security_fields_bad_signature_expiry_and_replay() -> None:
    client = TestClient(create_app(enforce_replay=True))

    # 1. Missing mandatory security field (proof_ref removed)
    env_valid = _make_signed_envelope("mcp", "anp", nonce=303)
    wire_missing = get_adapter("mcp").to_wire(env_valid)
    del wire_missing["params"]["_meta"]["io.verifiable_mas/security"]["proof_ref"]
    r_missing = client.post(
        "/translate",
        json={"source_protocol": "mcp", "target_protocol": "anp", "message": wire_missing},
    )
    assert r_missing.status_code == 400

    # 2. Tampered commitment after signing -> 401 invalid ECDSA signature
    wire_bad_sig = get_adapter("mcp").to_wire(env_valid)
    wire_bad_sig["params"]["_meta"]["io.verifiable_mas/security"]["input_commitment"] = "12345"
    r_sig = client.post(
        "/translate",
        json={"source_protocol": "mcp", "target_protocol": "anp", "message": wire_bad_sig},
    )
    assert r_sig.status_code == 401

    # 3. Expired envelope -> 400
    env_expired = _make_signed_envelope("a2a", "mcp", nonce=304, expiry_offset_s=-10)
    wire_expired = get_adapter("a2a").to_wire(env_expired)
    r_exp = client.post(
        "/translate",
        json={"source_protocol": "a2a", "target_protocol": "mcp", "message": wire_expired},
    )
    assert r_exp.status_code == 400

    # 4. Replay nonce -> first 200, second 409
    wire_ok = get_adapter("mcp").to_wire(env_valid)
    r_first = client.post(
        "/translate",
        json={"source_protocol": "mcp", "target_protocol": "anp", "message": wire_ok},
    )
    assert r_first.status_code == 200
    r_replay = client.post(
        "/translate",
        json={"source_protocol": "mcp", "target_protocol": "anp", "message": wire_ok},
    )
    assert r_replay.status_code == 409


@pytest.mark.parametrize("proto", PROTOCOLS)
def test_native_baseline_endpoints(proto: ProtocolName) -> None:
    client = TestClient(create_app())
    env = _make_signed_envelope(proto, proto, nonce=500)
    wire = get_adapter(proto).to_wire(env)
    resp = client.post(f"/native/{proto}", json={"message": wire})
    assert resp.status_code == 200
    assert resp.json()["protocol"] == proto
