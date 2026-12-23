"""Canonical MessageEnvelope and ECDSA secp256k1 signing/verification."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Literal, Optional
from eth_account import Account
from eth_account.messages import encode_defunct
from pydantic import BaseModel, Field

ProtocolName = Literal["mcp", "a2a", "acp", "anp"]

MANDATORY_SECURITY_FIELDS = (
    "agent_id",
    "task_id",
    "nonce",
    "expiry",
    "model_commitment",
    "input_commitment",
    "proof_ref",
    "signature",
)


class MessageEnvelope(BaseModel):
    """Protocol-independent canonical envelope preserving verifiable inference metadata."""

    message_id: str
    correlation_id: str
    agent_id: str
    recipient_id: str
    task_id: int = Field(..., ge=0)
    nonce: int = Field(..., gt=0)
    created_at: int = Field(default_factory=lambda: int(time.time()))
    expiry: int = Field(..., gt=0)

    source_protocol: ProtocolName
    target_protocol: ProtocolName
    protocol_version: str

    capability: str
    content_type: str = "application/json"
    payload: dict[str, Any] = Field(default_factory=dict)

    model_id: str
    model_version: int = Field(..., ge=1)
    circuit_id: str
    model_commitment: str
    input_commitment: str
    output_commitment: Optional[str] = None
    proof_ref: str
    verification_status: str = "verified"
    tx_ref: Optional[str] = None

    signer_address: str
    signature: str = ""


def canonical_signing_dict(envelope: MessageEnvelope) -> dict[str, Any]:
    """Return the protocol-invariant subset signed by the originating agent.

    Excludes hop routing fields (target_protocol, protocol_version) and signature
    itself so the agent's ECDSA secp256k1 signature survives cross-protocol translation.
    """
    return {
        "message_id": envelope.message_id,
        "correlation_id": envelope.correlation_id,
        "agent_id": envelope.agent_id,
        "recipient_id": envelope.recipient_id,
        "task_id": envelope.task_id,
        "nonce": envelope.nonce,
        "created_at": envelope.created_at,
        "expiry": envelope.expiry,
        "source_protocol": envelope.source_protocol,
        "capability": envelope.capability,
        "content_type": envelope.content_type,
        "payload": envelope.payload,
        "model_id": envelope.model_id,
        "model_version": envelope.model_version,
        "circuit_id": envelope.circuit_id,
        "model_commitment": envelope.model_commitment,
        "input_commitment": envelope.input_commitment,
        "output_commitment": envelope.output_commitment,
        "proof_ref": envelope.proof_ref,
        "verification_status": envelope.verification_status,
        "tx_ref": envelope.tx_ref,
        "signer_address": envelope.signer_address.lower(),
    }


def canonical_serialize(envelope: MessageEnvelope) -> bytes:
    """Deterministic compact JSON encoding for hashing and ECDSA signing."""
    return json.dumps(
        canonical_signing_dict(envelope),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def canonical_digest_hex(envelope: MessageEnvelope) -> str:
    """SHA-256 hex digest of the canonical signing serialization."""
    return "0x" + hashlib.sha256(canonical_serialize(envelope)).hexdigest()


def sign_envelope(envelope: MessageEnvelope, private_key: str) -> MessageEnvelope:
    """Sign a canonical MessageEnvelope using an ECDSA secp256k1 private key."""
    acct = Account.from_key(private_key)
    updated = envelope.model_copy(update={"signer_address": acct.address})
    msg = encode_defunct(canonical_serialize(updated))
    signed = acct.sign_message(msg)
    sig_hex = signed.signature.hex()
    if not sig_hex.startswith("0x"):
        sig_hex = "0x" + sig_hex
    return updated.model_copy(update={"signature": sig_hex})


def verify_envelope_signature(envelope: MessageEnvelope) -> bool:
    """Verify ECDSA secp256k1 signature against envelope.signer_address."""
    if not envelope.signature or not envelope.signer_address:
        return False
    try:
        msg = encode_defunct(canonical_serialize(envelope))
        recovered = Account.recover_message(msg, signature=envelope.signature)
        return recovered.lower() == envelope.signer_address.lower()
    except Exception:
        return False
