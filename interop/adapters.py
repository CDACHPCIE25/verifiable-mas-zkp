"""Protocol adapters (MCP, A2A, ACP, ANP) and CapabilityMatrix security guard."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from .envelope import MANDATORY_SECURITY_FIELDS, MessageEnvelope, ProtocolName


class InteropError(Exception):
    """Base error for adapter parsing and translation failures."""


class MissingSecurityFieldError(InteropError):
    """Raised when a required verifiable-inference security field is missing."""


class IncompatibleProtocolError(InteropError):
    """Raised when target protocol/profile cannot represent mandatory security fields."""


@dataclass(frozen=True)
class ProtocolProfile:
    """Declared protocol specification version and supported security capabilities."""

    protocol: ProtocolName
    version: str
    supported_security_fields: frozenset[str]
    supports_extensions: bool


DEFAULT_PROTOCOL_PROFILES: Dict[Tuple[ProtocolName, Optional[str]], ProtocolProfile] = {
    ("mcp", "2026-07-28"): ProtocolProfile(
        protocol="mcp",
        version="2026-07-28",
        supported_security_fields=frozenset(MANDATORY_SECURITY_FIELDS),
        supports_extensions=True,
    ),
    ("a2a", "1.0.0"): ProtocolProfile(
        protocol="a2a",
        version="1.0.0",
        supported_security_fields=frozenset(MANDATORY_SECURITY_FIELDS),
        supports_extensions=True,
    ),
    ("acp", "compat-0.2"): ProtocolProfile(
        protocol="acp",
        version="compat-0.2",
        supported_security_fields=frozenset(MANDATORY_SECURITY_FIELDS),
        supports_extensions=True,
    ),
    # Restricted legacy ACP mode lacking security extensions (used to validate downgrade rejection)
    ("acp", "restricted-legacy"): ProtocolProfile(
        protocol="acp",
        version="restricted-legacy",
        supported_security_fields=frozenset({"agent_id", "task_id"}),
        supports_extensions=False,
    ),
    ("anp", "1.2"): ProtocolProfile(
        protocol="anp",
        version="1.2",
        supported_security_fields=frozenset(MANDATORY_SECURITY_FIELDS),
        supports_extensions=True,
    ),
}

DEFAULT_VERSION_BY_PROTOCOL: Dict[ProtocolName, str] = {
    "mcp": "2026-07-28",
    "a2a": "1.0.0",
    "acp": "compat-0.2",
    "anp": "1.2",
}


class CapabilityMatrix:
    """Checks semantic and security compatibility across protocol translations."""

    def __init__(
        self,
        profiles: Optional[Dict[Tuple[ProtocolName, Optional[str]], ProtocolProfile]] = None,
    ) -> None:
        self.profiles = dict(profiles or DEFAULT_PROTOCOL_PROFILES)

    def resolve_profile(
        self, protocol: ProtocolName, version: Optional[str] = None
    ) -> ProtocolProfile:
        ver = version or DEFAULT_VERSION_BY_PROTOCOL[protocol]
        key = (protocol, ver)
        if key not in self.profiles:
            raise IncompatibleProtocolError(
                f"Unsupported protocol/profile: {protocol}@{ver}"
            )
        return self.profiles[key]

    def missing_security_fields(
        self,
        envelope: MessageEnvelope,
        target_protocol: ProtocolName,
        target_version: Optional[str] = None,
    ) -> List[str]:
        profile = self.resolve_profile(target_protocol, target_version)
        missing: List[str] = []
        for field in MANDATORY_SECURITY_FIELDS:
            val = getattr(envelope, field, None)
            if val is None or val == "":
                missing.append(f"envelope.{field} (empty)")
            elif field not in profile.supported_security_fields:
                missing.append(f"target.{field} (unsupported by {profile.protocol}@{profile.version})")
        return missing

    def assert_compatible(
        self,
        envelope: MessageEnvelope,
        target_protocol: ProtocolName,
        target_version: Optional[str] = None,
    ) -> ProtocolProfile:
        profile = self.resolve_profile(target_protocol, target_version)
        missing = self.missing_security_fields(envelope, target_protocol, target_version)
        if missing:
            raise IncompatibleProtocolError(
                f"Rejected unsafe translation {envelope.source_protocol} -> "
                f"{target_protocol}@{profile.version}: drops/misses {', '.join(missing)}"
            )
        return profile


def _security_metadata_block(envelope: MessageEnvelope) -> Dict[str, Any]:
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
        "model_id": envelope.model_id,
        "model_version": envelope.model_version,
        "circuit_id": envelope.circuit_id,
        "model_commitment": envelope.model_commitment,
        "input_commitment": envelope.input_commitment,
        "output_commitment": envelope.output_commitment,
        "proof_ref": envelope.proof_ref,
        "verification_status": envelope.verification_status,
        "tx_ref": envelope.tx_ref,
        "signer_address": envelope.signer_address,
        "signature": envelope.signature,
    }


def _envelope_from_security_and_payload(
    sec: Dict[str, Any],
    payload: Dict[str, Any],
    source_protocol: ProtocolName,
    target_protocol: ProtocolName,
    protocol_version: str,
) -> MessageEnvelope:
    for field in MANDATORY_SECURITY_FIELDS:
        if field not in sec or sec[field] in (None, ""):
            raise MissingSecurityFieldError(
                f"Missing mandatory security field '{field}' in {source_protocol} message"
            )
    try:
        return MessageEnvelope(
            message_id=sec["message_id"],
            correlation_id=sec["correlation_id"],
            agent_id=sec["agent_id"],
            recipient_id=sec["recipient_id"],
            task_id=int(sec["task_id"]),
            nonce=int(sec["nonce"]),
            created_at=int(sec["created_at"]),
            expiry=int(sec["expiry"]),
            source_protocol=sec.get("source_protocol", source_protocol),
            target_protocol=target_protocol,
            protocol_version=protocol_version,
            capability=sec["capability"],
            content_type=sec.get("content_type", "application/json"),
            payload=payload,
            model_id=sec["model_id"],
            model_version=int(sec["model_version"]),
            circuit_id=sec["circuit_id"],
            model_commitment=sec["model_commitment"],
            input_commitment=sec["input_commitment"],
            output_commitment=sec.get("output_commitment"),
            proof_ref=sec["proof_ref"],
            verification_status=sec.get("verification_status", "verified"),
            tx_ref=sec.get("tx_ref"),
            signer_address=sec["signer_address"],
            signature=sec["signature"],
        )
    except KeyError as exc:
        raise MissingSecurityFieldError(
            f"Missing envelope field {exc} in {source_protocol} message"
        ) from exc


class ProtocolAdapter:
    """Base interface for translating between wire protocol payloads and MessageEnvelope."""

    protocol: ProtocolName
    default_version: str

    def to_wire(
        self, envelope: MessageEnvelope, version: Optional[str] = None
    ) -> Dict[str, Any]:
        raise NotImplementedError

    def from_wire(
        self,
        raw: Dict[str, Any],
        target_protocol: ProtocolName = "mcp",
        version: Optional[str] = None,
    ) -> MessageEnvelope:
        raise NotImplementedError


class MCPAdapter(ProtocolAdapter):
    """Model Context Protocol (2026-07-28) JSON-RPC 2.0 tool-call adapter."""

    protocol: ProtocolName = "mcp"
    default_version = "2026-07-28"

    def to_wire(
        self, envelope: MessageEnvelope, version: Optional[str] = None
    ) -> Dict[str, Any]:
        ver = version or self.default_version
        return {
            "jsonrpc": "2.0",
            "id": envelope.message_id,
            "method": "tools/call",
            "params": {
                "name": envelope.capability,
                "arguments": envelope.payload,
                "_meta": {
                    "io.modelcontextprotocol/version": ver,
                    "io.verifiable_mas/security": _security_metadata_block(envelope),
                },
            },
        }

    def from_wire(
        self,
        raw: Dict[str, Any],
        target_protocol: ProtocolName = "mcp",
        version: Optional[str] = None,
    ) -> MessageEnvelope:
        if raw.get("jsonrpc") != "2.0" or "params" not in raw:
            raise InteropError("Invalid MCP JSON-RPC 2.0 message")
        params = raw["params"]
        meta = params.get("_meta", {})
        sec = meta.get("io.verifiable_mas/security")
        if not isinstance(sec, dict):
            raise MissingSecurityFieldError("Missing MCP _meta['io.verifiable_mas/security']")
        ver = version or meta.get("io.modelcontextprotocol/version", self.default_version)
        return _envelope_from_security_and_payload(
            sec,
            params.get("arguments", {}),
            source_protocol="mcp",
            target_protocol=target_protocol,
            protocol_version=ver,
        )


class A2AAdapter(ProtocolAdapter):
    """Agent2Agent (A2A v1.0.0) JSON-RPC Task/Message adapter."""

    protocol: ProtocolName = "a2a"
    default_version = "1.0.0"

    def to_wire(
        self, envelope: MessageEnvelope, version: Optional[str] = None
    ) -> Dict[str, Any]:
        ver = version or self.default_version
        return {
            "jsonrpc": "2.0",
            "id": envelope.message_id,
            "method": "SendMessage",
            "headers": {"A2A-Version": ver},
            "params": {
                "task": {
                    "id": str(envelope.task_id),
                    "contextId": envelope.correlation_id,
                    "status": {"state": "TASK_STATE_SUBMITTED"},
                    "message": {
                        "role": "ROLE_USER",
                        "parts": [{"data": envelope.payload}],
                    },
                    "metadata": {
                        "verifiable_mas": _security_metadata_block(envelope),
                    },
                }
            },
        }

    def from_wire(
        self,
        raw: Dict[str, Any],
        target_protocol: ProtocolName = "a2a",
        version: Optional[str] = None,
    ) -> MessageEnvelope:
        task = raw.get("params", {}).get("task")
        if not isinstance(task, dict):
            raise InteropError("Invalid A2A Task payload")
        sec = task.get("metadata", {}).get("verifiable_mas")
        if not isinstance(sec, dict):
            raise MissingSecurityFieldError("Missing A2A task.metadata.verifiable_mas")
        parts = task.get("message", {}).get("parts", [])
        payload = parts[0].get("data", {}) if parts else {}
        ver = version or raw.get("headers", {}).get("A2A-Version", self.default_version)
        return _envelope_from_security_and_payload(
            sec,
            payload,
            source_protocol="a2a",
            target_protocol=target_protocol,
            protocol_version=ver,
        )


class ACPAdapter(ProtocolAdapter):
    """Legacy ACP compatibility adapter (supports compat-0.2 and restricted-legacy check)."""

    protocol: ProtocolName = "acp"
    default_version = "compat-0.2"

    def to_wire(
        self, envelope: MessageEnvelope, version: Optional[str] = None
    ) -> Dict[str, Any]:
        ver = version or self.default_version
        base = {
            "acp_version": ver,
            "run_id": envelope.message_id,
            "agent_name": envelope.recipient_id,
            "task_id": envelope.task_id,
            "input": [{"content_type": envelope.content_type, "content": envelope.payload}],
        }
        if ver != "restricted-legacy":
            base["extensions"] = {"verifiable_mas": _security_metadata_block(envelope)}
        return base

    def from_wire(
        self,
        raw: Dict[str, Any],
        target_protocol: ProtocolName = "acp",
        version: Optional[str] = None,
    ) -> MessageEnvelope:
        sec = raw.get("extensions", {}).get("verifiable_mas")
        if not isinstance(sec, dict):
            raise MissingSecurityFieldError(
                "Missing ACP extensions.verifiable_mas security block"
            )
        inp = raw.get("input", [])
        payload = inp[0].get("content", {}) if inp else {}
        ver = version or raw.get("acp_version", self.default_version)
        return _envelope_from_security_and_payload(
            sec,
            payload,
            source_protocol="acp",
            target_protocol=target_protocol,
            protocol_version=ver,
        )


class ANPAdapter(ProtocolAdapter):
    """Agent Network Protocol (v1.2) DID-wrapped JSON-LD envelope adapter."""

    protocol: ProtocolName = "anp"
    default_version = "1.2"

    def to_wire(
        self, envelope: MessageEnvelope, version: Optional[str] = None
    ) -> Dict[str, Any]:
        ver = version or self.default_version
        return {
            "@context": [
                "https://www.agent-network-protocol.com/specs/v1.2",
                "https://w3id.org/security/v2",
            ],
            "anpVersion": ver,
            "senderDid": f"did:wba:agents.local:{envelope.agent_id}",
            "recipientDid": f"did:wba:agents.local:{envelope.recipient_id}",
            "anpAuth": {
                "method": "ANP-02",
                "signerAddress": envelope.signer_address,
                "signature": envelope.signature,
            },
            "verifiableSecurity": _security_metadata_block(envelope),
            "body": envelope.payload,
        }

    def from_wire(
        self,
        raw: Dict[str, Any],
        target_protocol: ProtocolName = "anp",
        version: Optional[str] = None,
    ) -> MessageEnvelope:
        sec = raw.get("verifiableSecurity")
        if not isinstance(sec, dict):
            raise MissingSecurityFieldError("Missing ANP verifiableSecurity block")
        ver = version or raw.get("anpVersion", self.default_version)
        return _envelope_from_security_and_payload(
            sec,
            raw.get("body", {}),
            source_protocol="anp",
            target_protocol=target_protocol,
            protocol_version=ver,
        )


ADAPTERS: Dict[ProtocolName, ProtocolAdapter] = {
    "mcp": MCPAdapter(),
    "a2a": A2AAdapter(),
    "acp": ACPAdapter(),
    "anp": ANPAdapter(),
}


def get_adapter(protocol: ProtocolName) -> ProtocolAdapter:
    if protocol not in ADAPTERS:
        raise IncompatibleProtocolError(f"Unknown protocol: {protocol}")
    return ADAPTERS[protocol]
