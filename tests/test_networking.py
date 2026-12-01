import boto3
import pytest

from cloudaudit.checks.networking import _exposed_admin_ports
from cloudaudit.models import Status
from tests.conftest import run_one

OPEN = [{"CidrIp": "0.0.0.0/0"}]


@pytest.mark.parametrize(
    "perm, expected",
    [
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": OPEN}, [22]),
        ({"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": OPEN}, [22, 3389]),
        ({"IpProtocol": "-1", "IpRanges": OPEN}, [22, 3389]),
        ({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": OPEN}, []),
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
          "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}, []),
    ],
)
def test_exposed_admin_ports(perm, expected):
    assert _exposed_admin_ports(perm) == expected


def test_open_ssh_group_fails_others_pass(ctx):
    ec2 = boto3.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    bad = ec2.create_security_group(GroupName="bad", Description="x", VpcId=vpc_id)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=bad,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": OPEN}],
    )

    findings = run_one(ctx, "cis-5.2")
    failed = {f.resource_id for f in findings if f.status is Status.FAIL}
    assert failed == {bad}
    assert any(f.status is Status.PASS for f in findings)
