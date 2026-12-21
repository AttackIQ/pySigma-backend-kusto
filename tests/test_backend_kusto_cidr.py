import pytest
from sigma.collection import SigmaCollection

from sigma.backends.kusto import KustoBackend


def expected_cidr_expression(network):
    function = "ipv6_is_match" if ":" in network else "ipv4_is_in_range"
    return f'{function}(IpAddress, "{network}")'


def convert_cidr(networks, condition="selection"):
    values = "\n".join(f"            - '{network}'" for network in networks)

    rule = SigmaCollection.from_yaml(f"""
title: CIDR Regression Test
status: test
logsource:
    product: windows
    service: security
detection:
    selection:
        IpAddress|cidr:
{values}
    condition: {condition}
level: informational
""")

    return KustoBackend().convert(rule)[0]


@pytest.mark.parametrize(
    "network",
    [
        "fc00::/7",
        "fe80::/10",
        "::1/128",
        "::ffff:c0a8:0/112",
    ],
)
def test_ipv6_cidr_conversion(network):
    query = convert_cidr([network])

    if network == "::ffff:c0a8:0/112":
        assert '"::ffff:c0a8:0/112"' in query or '"::ffff:192.168.0.0/112"' in query
    else:
        assert f'"{network}"' in query
    assert "ipv4_is_in_range(" not in query


def test_mixed_ipv4_ipv6_cidr_conversion():
    query = convert_cidr(
        [
            "10.0.0.0/8",
            "fc00::/7",
        ]
    )

    assert '"10.0.0.0/8"' in query
    assert '"fc00::/7"' in query
    assert "or" in query
    assert 'ipv4_is_in_range(IpAddress, "fc00::/7")' not in query


def test_negated_ipv6_cidr_conversion():
    query = convert_cidr(
        ["fc00::/7"],
        condition="not selection",
    )

    assert "not" in query.lower()
    assert '"fc00::/7"' in query
    assert "ipv4_is_in_range(" not in query


@pytest.mark.parametrize(
    "network",
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    ],
)
def test_cidr_match_expression(network):
    query = convert_cidr([network])

    assert query == (expected_cidr_expression(network))


@pytest.mark.parametrize(
    "networks",
    [
        ["10.0.0.0/8", "192.168.0.0/16"],
        ["fc00::/7", "fe80::/10"],
        ["10.0.0.0/8", "fc00::/7"],
    ],
)
def test_cidr_list_match_expression(networks):
    query = convert_cidr(networks)

    expected = " or ".join(expected_cidr_expression(network) for network in networks)

    assert query == expected


def test_negated_cidr_match_expression():
    query = convert_cidr(
        ["fc00::/7"],
        condition="not selection",
    )

    assert query == ('not(ipv6_is_match(IpAddress, "fc00::/7"))')


def test_negated_ipv4_cidr_conversion():
    query = convert_cidr(
        ["10.0.0.0/8"],
        condition="not selection",
    )

    assert query == ('not(ipv4_is_in_range(IpAddress, "10.0.0.0/8"))')


def test_negated_mixed_cidr_conversion():
    query = convert_cidr(
        ["10.0.0.0/8", "fc00::/7"],
        condition="not selection",
    )

    assert query == ('not((ipv4_is_in_range(IpAddress, "10.0.0.0/8") ' 'or ipv6_is_match(IpAddress, "fc00::/7")))')
