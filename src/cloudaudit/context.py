"""ScanContext: the one object every check receives.

Owns the boto3 session, the regions in scope, and a client cache so that
checks never construct their own clients (and tests can swap in moto).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import boto3


@dataclass
class ScanContext:
    session: boto3.Session
    regions: list[str]
    _clients: dict[tuple[str, str], Any] = field(default_factory=dict, repr=False)
    _account_id: str | None = field(default=None, repr=False)

    @classmethod
    def create(cls, profile: str | None = None, regions: list[str] | None = None) -> ScanContext:
        session = boto3.Session(profile_name=profile)
        if not regions:
            regions = [session.region_name or "us-east-1"]
        return cls(session=session, regions=list(regions))

    @property
    def home_region(self) -> str:
        """Region used for global services (IAM, S3 listing, STS)."""
        return self.regions[0]

    def client(self, service: str, region: str | None = None) -> Any:
        region = region or self.home_region
        key = (service, region)
        if key not in self._clients:
            self._clients[key] = self.session.client(service, region_name=region)
        return self._clients[key]

    @property
    def account_id(self) -> str:
        if self._account_id is None:
            self._account_id = self.client("sts").get_caller_identity()["Account"]
        return self._account_id
