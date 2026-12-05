from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi.responses import JSONResponse


@dataclass(slots=True)
class GatewayError(Exception):
    status_code: int
    message: str
    error_type: str
    code: str
    param: str | None = None
    category: str | None = None
    phase: str | None = None

    def payload(self) -> dict[str, Any]:
        error: dict[str, Any] = {
            "message": self.message,
            "type": self.error_type,
            "param": self.param,
            "code": self.code,
        }
        if self.category is not None:
            error["category"] = self.category
        if self.phase is not None:
            error["phase"] = self.phase
        return {"error": error}

    def response(self, request_id: str) -> JSONResponse:
        return JSONResponse(
            status_code=self.status_code,
            content=self.payload(),
            headers={"X-Request-ID": request_id},
        )


def invalid_request(
    message: str,
    param: str | None = None,
    code: str = "invalid_request",
    category: str | None = None,
    phase: str | None = None,
) -> GatewayError:
    return GatewayError(400, message, "invalid_request_error", code, param, category, phase)


def context_error(message: str) -> GatewayError:
    return GatewayError(400, message, "invalid_request_error", "context_length_exceeded", "messages")


def provider_error(message: str, code: str = "provider_error", status_code: int = 502) -> GatewayError:
    return GatewayError(status_code, message, code, code, None)
