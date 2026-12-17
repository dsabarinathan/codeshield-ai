from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, StrictBool

Category = Literal["bugs", "security", "privacy", "quality", "web", "compliance", "dependencies", "threats"]
Severity = Literal["critical", "high", "medium", "low", "informational"]
Level = Literal["high", "medium", "low"]
ORDER = ["critical", "high", "medium", "low", "informational"]
ALL = ["bugs", "security", "privacy", "quality", "dependencies", "web", "compliance", "threats"]


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["github", "website", "combined"]
    github_url: str | None = Field(None, max_length=300)
    website_url: str | None = Field(None, max_length=1024)
    authorized: StrictBool
    ai_consent: StrictBool = False
    multi_agent: StrictBool = False
    categories: list[Category] = Field(default_factory=lambda: ALL.copy(), min_length=1, max_length=8)


class Finding(BaseModel):
    id: str
    rule: str
    title: str
    category: Category
    severity: Severity
    confidence: Level
    source: Literal["github", "website", "demo"]
    file: str | None = None
    line: int | None = None
    url: str | None = None
    evidence: str
    description: str
    business_impact: str
    future_risk: str
    recommendation: str
    suggested_fix: str | None = None
    status: Literal["requires_review", "observed", "potential", "fix_suggested"]
    ai_review: str | None = None
    ai_test_case: str | None = None
    ai_expected_result: str | None = None
    snippet: str | None = None
    cwe: str | None = None
    owasp: str | None = None
    origin: Literal["rule", "ai"] = "rule"


class Threat(BaseModel):
    review: str
    monitor: str
    name: str
    finding_ids: list[str]
    assets: list[str]
    likelihood: Level
    impact: str
    consequences: str
    controls: str
    confidence: Level
    severity: Severity
    origin: str = "rule"
