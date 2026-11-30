"""The owner's rules, checked on this machine before every request."""

import ipaddress
from urllib.parse import urlsplit

from vahan.config import Policy

NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Addresses the standard library calls global that are still not the public internet.
NOT_PUBLIC = tuple(
    ipaddress.ip_network(network)
    for network in (
        "::/96",  # the old way of writing an IPv4 address inside IPv6
        "fec0::/10",  # the old private IPv6 range
        "64:ff9b:1::/48",  # RFC 8215 local-use IPv4/IPv6 translation
        "168.63.129.16/32",  # Azure's service address, reachable only from its VMs
    )
)


def is_public(address: str) -> bool:
    """True only for an ordinary address on the public internet.

    Private, loopback, link-local, carrier-grade NAT, metadata and multicast
    addresses are not. IPv6 forms that wrap an IPv4 address are unwrapped first.
    """
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if ip.version == 6:
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour:
            ip = ip.sixtofour
        elif ip.teredo:
            return False
        elif ip in NAT64:
            ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    if any(ip in network for network in NOT_PUBLIC if network.version == ip.version):
        return False
    return ip.is_global and not ip.is_multicast


def refusal(policy: Policy, url: str) -> str | None:
    """Why this URL may not be requested, before any name is looked up. None if it may."""
    if not policy.execution:
        return "execution is turned off on this device"
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return "only http and https are allowed"
    host = (parts.hostname or "").rstrip(".").lower()
    if not host or "@" in parts.netloc:
        return "the URL needs a plain host"
    if policy.allowed_domains and not any(
        host == domain or host.endswith("." + domain) for domain in policy.allowed_domains
    ):
        return f"{host} is not in allowed_domains"
    return None
