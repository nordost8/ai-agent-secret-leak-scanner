"""Shared records for findings and file hits.

Findings never carry the raw secret. Callers that need the value re-read it
from the original file and check it against ``sha256``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from keysweep.util.jsonio import as_bool, as_dict, as_int, as_list, as_str


@dataclass
class FileHit:
    """One file that contained a secret."""

    path: str
    agent: str = ""
    category: str = ""
    location_id: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "agent": self.agent,
            "category": self.category,
            "location_id": self.location_id,
        }

    @classmethod
    def from_dict(cls, value: object) -> FileHit:
        data = as_dict(value)
        return cls(
            path=as_str(data.get("path")),
            agent=as_str(data.get("agent")),
            category=as_str(data.get("category")),
            location_id=as_str(data.get("location_id")),
        )


@dataclass
class Finding:
    """One distinct secret, identified by the sha256 of its bytes."""

    rule_id: str
    name: str
    provider: str
    kind: str
    risk: str
    sha256: str
    masked: str
    length: int
    verifier: str | None
    requires_context: bool
    context_family: str
    rotate_url: str
    vars: list[str] = field(default_factory=list)
    files: list[FileHit] = field(default_factory=list)
    status: str | None = None
    info: str = ""
    account: str = ""
    scopes: str = ""
    noise: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "provider": self.provider,
            "kind": self.kind,
            "risk": self.risk,
            "sha256": self.sha256,
            "masked": self.masked,
            "length": self.length,
            "verifier": self.verifier,
            "requires_context": self.requires_context,
            "context_family": self.context_family,
            "rotate_url": self.rotate_url,
            "vars": list(self.vars),
            "files": [hit.to_dict() for hit in self.files],
            "status": self.status,
            "info": self.info,
            "account": self.account,
            "scopes": self.scopes,
            "noise": self.noise,
        }

    @classmethod
    def from_dict(cls, value: object) -> Finding:
        data = as_dict(value)
        verifier = data.get("verifier")
        status = data.get("status")
        return cls(
            rule_id=as_str(data.get("rule_id")),
            name=as_str(data.get("name")),
            provider=as_str(data.get("provider")),
            kind=as_str(data.get("kind")),
            risk=as_str(data.get("risk")),
            sha256=as_str(data.get("sha256")),
            masked=as_str(data.get("masked")),
            length=as_int(data.get("length")),
            verifier=verifier if isinstance(verifier, str) else None,
            requires_context=as_bool(data.get("requires_context")),
            context_family=as_str(data.get("context_family")),
            rotate_url=as_str(data.get("rotate_url")),
            vars=[as_str(item) for item in as_list(data.get("vars")) if as_str(item)],
            files=[FileHit.from_dict(item) for item in as_list(data.get("files"))],
            status=status if isinstance(status, str) else None,
            info=as_str(data.get("info")),
            account=as_str(data.get("account")),
            scopes=as_str(data.get("scopes")),
            noise=as_bool(data.get("noise")),
        )
