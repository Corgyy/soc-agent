"""Validated input contract for CLI, Web and LangGraph API (BUG-05/BUG-08)."""
import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from pydantic import (BaseModel, ConfigDict, Field, ValidationError, create_model,
                      field_validator, model_validator)

from orchestrator.state import CaseState, DatasetMode, InvestigateMode
from orchestrator.ioc_parser import extract_ioc_from_text


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


class _CaseInputBase(BaseModel):
    """Validated operator fields; internal CaseState fields are added below."""

    model_config = ConfigDict(extra="allow")

    ioc: Optional[str] = None
    target_timestamp: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    rule_id: Optional[str] = None
    document_id: Optional[str] = None
    document_index: Optional[str] = None
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    mode: Optional[InvestigateMode] = None
    dataset_mode: Optional[DatasetMode] = None
    time_window_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    trigger_min_level: Optional[int] = Field(default=None, ge=0, le=16)
    correlation_min_level: Optional[int] = Field(default=None, ge=0, le=16)
    output_dir: Optional[str] = None

    @field_validator("ioc", mode="before")
    @classmethod
    def _validate_ioc(cls, value):
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("ioc must be a string")
        value = value.strip()
        if not value:
            return None
        if any(character.isspace() for character in value):
            extracted = extract_ioc_from_text(value)
            if not extracted:
                raise ValueError("ioc must be an IP, domain, hash or URL, not a sentence")
            value = extracted
        if len(value) > 255:
            raise ValueError("ioc must be at most 255 characters")
        return value

    @field_validator("rule_id", "document_id", "document_index", mode="before")
    @classmethod
    def _validate_selector(cls, value, info):
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError(f"{info.field_name} must be a string")
        value = value.strip()
        if not value:
            return None
        if len(value) > 512:
            raise ValueError(f"{info.field_name} must be at most 512 characters")
        return value

    @field_validator("source_ip", "dest_ip", mode="before")
    @classmethod
    def _validate_ip_selector(cls, value, info):
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError(f"{info.field_name} must be an IP string")
        value = value.strip()
        if not value:
            return None
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ValueError(f"{info.field_name} must be a valid IP address") from None
        return value

    @field_validator("target_timestamp", "start_time", "end_time", mode="before")
    @classmethod
    def _validate_timestamp(cls, value, info):
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError(f"{info.field_name} must be an ISO-8601 string")
        value = value.strip()
        if not value:
            return None
        try:
            _parse_iso(value)
        except ValueError:
            raise ValueError(
                f"{info.field_name} must be ISO-8601 (e.g. 2026-11-13T10:00:00Z)"
            ) from None
        return value

    @model_validator(mode="after")
    def _cross_field(self):
        selectors = (
            self.ioc, self.target_timestamp, self.rule_id, self.document_id,
            self.source_ip, self.dest_ip, self.port,
        )
        if not any(selectors) and not (self.start_time and self.end_time):
            raise ValueError(
                "Supply ioc, target_timestamp, rule_id, document_id, "
                "source_ip/dest_ip/port, or start_time+end_time"
            )
        if bool(self.start_time) != bool(self.end_time):
            raise ValueError("start_time and end_time must be supplied together")
        if self.start_time and self.end_time:
            if _parse_iso(self.end_time) < _parse_iso(self.start_time):
                raise ValueError("end_time must be >= start_time")
        return self


# The graph input schema must carry every CaseState field, otherwise LangGraph
# drops fields such as alert_file/sysmon_file before the first node runs.
_DYNAMIC_FIELDS = {
    name: (Optional[Any], None)
    for name in CaseState.__annotations__
    if name not in _CaseInputBase.model_fields
}
CaseInputState = create_model("CaseInputState", __base__=_CaseInputBase, **_DYNAMIC_FIELDS)


def validate_case_input(state: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], List[str]]:
    """Return (normalized state, errors). Empty errors means valid."""
    try:
        parsed = CaseInputState(**dict(state or {}))
    except ValidationError as exc:
        errors = []
        for item in exc.errors():
            location = ".".join(str(part) for part in item.get("loc", ())) or "input"
            errors.append(f"{location}: {item.get('msg')}")
        return {}, errors

    normalized = dict(state or {})
    for name in CaseInputState.model_fields:
        normalized[name] = getattr(parsed, name)
    return normalized, []
