from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl


class ScanRequest(BaseModel):
    """Shared API/CLI contract for a future authorized scan job."""

    model_config = ConfigDict(extra="forbid")

    target: HttpUrl
    profile: Literal["passive", "safe"] = "safe"
    authorization_id: str = Field(min_length=8, max_length=128)
    max_pages: int = Field(default=50, ge=1, le=500)
    max_requests: int = Field(default=200, ge=1, le=2000)
