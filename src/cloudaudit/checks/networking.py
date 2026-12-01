"""CIS Section 5: Networking."""

from __future__ import annotations

from collections.abc import Iterator

from cloudaudit.context import ScanContext
from cloudaudit.models import Result, Section, Severity, Status
from cloudaudit.registry import check

ADMIN_PORTS = (22, 3389)
OPEN_CIDR = "0.0.0.0/0"


def _exposed_admin_ports(permission: dict) -> list[int]:
    if not any(r.get("CidrIp") == OPEN_CIDR for r in permission.get("IpRanges", [])):
        return []
    if permission.get("IpProtocol") == "-1":  # all traffic
        return list(ADMIN_PORTS)
    low, high = permission.get("FromPort"), permission.get("ToPort")
    if low is None or high is None:
        return []
    return [p for p in ADMIN_PORTS if low <= p <= high]


@check(
    cis_id="5.2",
    title="Ensure no security groups allow ingress from 0.0.0.0/0 to remote admin ports",
    section=Section.NETWORKING,
    severity=Severity.HIGH,
    remediation="Remove 0.0.0.0/0 rules for ports 22/3389; use SSM Session Manager or a VPN.",
)
def sg_open_admin_ports(ctx: ScanContext) -> Iterator[Result]:
    for region in ctx.regions:
        paginator = ctx.client("ec2", region).get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page["SecurityGroups"]:
                exposed = sorted(
                    {p for perm in sg.get("IpPermissions", []) for p in _exposed_admin_ports(perm)}
                )
                if exposed:
                    msg = f"Ports {exposed} open to {OPEN_CIDR}."
                    yield Result(Status.FAIL, sg["GroupId"], msg, region=region)
                else:
                    yield Result(Status.PASS, sg["GroupId"], "No admin ports open to the internet.",
                                 region=region)


# TODO (see docs/CHECKS.md): 5.3 same check for ::/0, 5.4 default SG restricts all traffic,
# 5.1 NACLs.
@check(
    cis_id="5.3",
    title="Ensure no security groups allow ingress from ::/0 to remote admin ports",
    section=Section.NETWORKING,
    severity=Severity.HIGH,
    remediation="Remove ::/0 rules for ports 22/3389; use SSM Session Manager or a VPN.",
)
def sg_open_admin_ports_ipv6(ctx: ScanContext) -> Iterator[Result]:
    for region in ctx.regions:
        paginator = ctx.client("ec2", region).get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page["SecurityGroups"]:
                exposed = sorted(
                    {p for perm in sg.get("IpPermissions", []) for p in _exposed_admin_ports(perm)}
                    if any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
                    else []
                )
                if exposed:
                    msg = f"Ports {exposed} open to ::/0."
                    yield Result(Status.FAIL, sg["GroupId"], msg, region=region)
                else:
                    yield Result(Status.PASS, sg["GroupId"], "No admin ports open to the internet.",
                                 region=region)

