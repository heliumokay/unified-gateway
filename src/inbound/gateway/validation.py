from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from shared.tool_contract import ToolContractError, enforce_inbound_tool_contract

from .errors import GatewayError, invalid_request


class _AllowExtraModel(BaseModel):
    class Config:
        extra = "allow"


class ChatMessage(_AllowExtraModel):
    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: Any = None
    tool_calls: list[dict[str, Any]] | None = None
    tool_call_id: str | None = None
    name: str | None = None


class ChatRequest(_AllowExtraModel):
    model: str = Field(min_length=1)
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False
    tools: list[dict[str, Any]] | None = None
    tool_choice: Any = None
    max_tokens: int | None = Field(default=None, ge=1)
    max_completion_tokens: int | None = Field(default=None, ge=1)


def _parse(model: type[BaseModel], value: Any) -> BaseModel:
    if hasattr(model, "model_validate"):
        return model.model_validate(value)  # type: ignore[attr-defined]
    return model.parse_obj(value)


def validate_chat_request(raw: Any, *, tool_contract_compat_enabled: bool = False) -> ChatRequest:
    if not isinstance(raw, dict):
        raise invalid_request("Request body must be a JSON object.", None, "invalid_json_body")
    try:
        parsed = _parse(ChatRequest, raw)
    except ValidationError as exc:
        first = exc.errors()[0] if exc.errors() else {}
        location = first.get("loc", ())
        param = ".".join(str(x) for x in location) if location else None
        message = first.get("msg", "Invalid chat completion request")
        raise invalid_request(str(message), param, "invalid_chat_request") from exc

    assert isinstance(parsed, ChatRequest)
    for index, message in enumerate(parsed.messages):
        if message.role == "assistant" and message.content is None and not message.tool_calls:
            raise invalid_request(
                "Assistant message must contain content or tool_calls.",
                f"messages.{index}",
                "invalid_messages",
            )
        if message.role == "tool" and not message.tool_call_id:
            raise invalid_request(
                "Tool message must contain tool_call_id.",
                f"messages.{index}.tool_call_id",
                "invalid_messages",
            )
    if tool_contract_compat_enabled:
        try:
            enforce_inbound_tool_contract(raw.get("tools") if isinstance(raw, dict) else None)
        except ToolContractError as exc:
            public = exc.public_error()
            raise GatewayError(
                400,
                exc.message,
                str(public["type"]),
                exc.code,
                exc.param,
                exc.category,
                exc.phase,
            ) from exc
    return parsed


def is_required_tool_choice(tool_choice: Any) -> bool:
    if tool_choice == "required":
        return True
    return isinstance(tool_choice, dict) and tool_choice.get("type") == "function"
