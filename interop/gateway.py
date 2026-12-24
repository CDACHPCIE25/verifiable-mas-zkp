"""FastAPI / asyncio interoperability gateway with security validation and translation."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, Optional, Set, Tuple
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .adapters import (
    CapabilityMatrix,
    IncompatibleProtocolError,
    InteropError,
    MissingSecurityFieldError,
    get_adapter,
)
from .envelope import ProtocolName, canonical_digest_hex, verify_envelope_signature


class TranslateRequest(BaseModel):
    source_protocol: ProtocolName
    target_protocol: ProtocolName
    source_version: Optional[str] = None
    target_version: Optional[str] = None
    message: Dict[str, Any]
    check_replay: bool = True


class TranslateResponse(BaseModel):
    status: str
    source_protocol: ProtocolName
    target_protocol: ProtocolName
    target_version: str
    canonical_digest: str
    translation_ms: float
    translated_message: Dict[str, Any]


class NativeDispatchRequest(BaseModel):
    message: Dict[str, Any]


class NonceReplayGuard:
    """Thread/async-safe per-agent nonce replay guard."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._seen: Set[Tuple[str, int]] = set()

    async def check_and_mark(self, agent_id: str, nonce: int) -> bool:
        async with self._lock:
            key = (agent_id, nonce)
            if key in self._seen:
                return False
            self._seen.add(key)
            return True

    async def reset(self) -> None:
        async with self._lock:
            self._seen.clear()


def create_app(enforce_replay: bool = True, enable_sig_check: bool = True) -> FastAPI:
    app = FastAPI(
        title="Verifiable MAS Interoperability Gateway",
        version="0.1.0",
    )
    matrix = CapabilityMatrix()
    replay_guard = NonceReplayGuard()

    @app.get("/health")
    async def health() -> Dict[str, str]:
        return {"status": "ok"}

    @app.post("/reset-nonces")
    async def reset_nonces() -> Dict[str, str]:
        await replay_guard.reset()
        return {"status": "reset"}

    @app.post("/translate", response_model=TranslateResponse)
    async def translate(req: TranslateRequest) -> TranslateResponse:
        t0 = time.perf_counter()
        try:
            src_adapter = get_adapter(req.source_protocol)
            envelope = src_adapter.from_wire(
                req.message,
                target_protocol=req.target_protocol,
                version=req.source_version,
            )
        except MissingSecurityFieldError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except InteropError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        now = int(time.time())
        if envelope.expiry <= now:
            raise HTTPException(
                status_code=400,
                detail=f"Envelope expired (expiry={envelope.expiry}, now={now})",
            )

        if enable_sig_check and not verify_envelope_signature(envelope):
            raise HTTPException(
                status_code=401,
                detail="Invalid ECDSA secp256k1 envelope signature",
            )

        try:
            profile = matrix.assert_compatible(
                envelope, req.target_protocol, req.target_version
            )
        except IncompatibleProtocolError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        if enforce_replay and req.check_replay:
            fresh = await replay_guard.check_and_mark(envelope.agent_id, envelope.nonce)
            if not fresh:
                raise HTTPException(
                    status_code=409,
                    detail=f"Replay nonce detected for agent={envelope.agent_id}, nonce={envelope.nonce}",
                )

        dst_adapter = get_adapter(req.target_protocol)
        translated = dst_adapter.to_wire(envelope, version=profile.version)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return TranslateResponse(
            status="translated",
            source_protocol=req.source_protocol,
            target_protocol=req.target_protocol,
            target_version=profile.version,
            canonical_digest=canonical_digest_hex(envelope),
            translation_ms=round(elapsed_ms, 4),
            translated_message=translated,
        )

    @app.post("/native/{protocol}")
    async def native_echo(protocol: ProtocolName, req: NativeDispatchRequest) -> Dict[str, Any]:
        """Direct single-protocol baseline endpoint (no cross-protocol translation)."""
        t0 = time.perf_counter()
        try:
            adapter = get_adapter(protocol)
            envelope = adapter.from_wire(req.message, target_protocol=protocol)
        except InteropError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if enable_sig_check and not verify_envelope_signature(envelope):
            raise HTTPException(status_code=401, detail="Invalid signature")

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "status": "ok",
            "protocol": protocol,
            "processing_ms": round(elapsed_ms, 4),
            "echo": req.message,
        }

    return app


app = create_app()
