"""Bounded text-only Chat Completions input and request-local DLP state."""
import json
import os
import re
import secrets
from collections import Counter
from typing import Literal

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator


def limit(name: str, default: int) -> int:
    raw = os.environ.get(name) or str(default)
    if not re.fullmatch(r"[1-9][0-9]{0,8}", raw):
        raise RuntimeError(f"Invalid positive limit: {name}")
    return int(raw)


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    role: Literal["system", "user", "assistant"]
    content: str

    @field_validator("content")
    @classmethod
    def check_text(cls, text):
        if not text.strip() or "\x00" in text or re.search("CONFIDENTIAL_", text, re.I):
            raise ValueError("Invalid text or reserved token namespace")
        text.encode("utf-8")
        return text


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    model: str = Field(default="auto", min_length=1, max_length=64)
    messages: list[Message] = Field(min_length=1)
    stream: bool = False


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate field")
    return obj


async def read_chat(request: Request, models, max_bytes, max_messages, max_chars):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "Expected application/json")
    if request.headers.get("content-encoding", "identity").lower() != "identity":
        raise HTTPException(415, "Unsupported content encoding")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > max_bytes:
            raise HTTPException(413, "Body too large")
        raw.extend(chunk)
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise HTTPException(400, "Invalid JSON") from None
    if isinstance(data, dict) and isinstance(data.get("messages"), list):
        if len(data["messages"]) > max_messages:
            raise HTTPException(413, "Too many messages")
    try:
        body = ChatRequest.model_validate(data)
    except ValidationError:
        raise HTTPException(422, "Invalid text chat request") from None
    body.model = body.model.strip().lower()
    if body.model not in models:
        raise HTTPException(422, "Unsupported model")
    if sum(len(m.content) for m in body.messages) > max_chars:
        raise HTTPException(413, "Total content too long")
    return body


LOCAL_TOKEN = re.compile(r"\[CONFIDENTIAL_([A-Z]+)_\d+\]")


def sanitize_context(messages, guardrail):
    # All external roles are untrusted. Only the gateway may add trusted rules.
    namespace = secrets.token_hex(12)
    mapping, reverse, counts, safe = {}, {}, Counter(), []
    for message in messages:
        text, local, decision = guardrail.sanitize_prompt(message.content)
        if decision["status"] == "BLOCKED":
            return [], {}, {"status": "BLOCKED", "logs": ["INJECTION_SIGNATURE"]}
        if decision["status"] != "SECURE":
            raise HTTPException(500, "Invalid screening result")

        # Translate per-message detector labels once, never merge local dictionaries.
        def translate(match):
            original = local[match[0]]
            if original not in reverse:
                kind = match[1]
                token = f"[CONFIDENTIAL_{kind}_{namespace}_{len(mapping) + 1}]"
                mapping[token] = original
                reverse[original] = token
                counts[kind] += 1
            return reverse[original]

        safe.append({"role": message.role, "content": LOCAL_TOKEN.sub(translate, text)})
    return safe, mapping, {"status": "SECURE", "entity_breakdown": dict(counts),
                           "logs": [f"DLP {k}: {v}" for k, v in counts.items()]}
