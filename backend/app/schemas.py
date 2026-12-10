from typing import Literal
from pydantic import BaseModel, Field

class VerifyRequest(BaseModel):
    case_id: str = Field(min_length=1)
    candidate_id: str = Field(min_length=1)
    mode: Literal["llm_only_simulation", "scanner_only", "autopatchverify"] = "autopatchverify"

class VerifyResponse(BaseModel):
    case_id: str
    candidate_id: str
    mode: str
    decision: Literal["ACCEPT", "REJECT", "REVIEW"]
    security_passed: bool
    functionality_passed: bool | None
    regression_passed: bool | None
    checks: list[dict]
    explanation: str
    latency_ms: float
    safety_note: str
