"""Client addresses behind trusted reverse proxies, and privacy-preserving network labels.

Resolution (``Settings.trusted_proxies``)
-----------------------------------------
``X-Forwarded-For`` is client-controlled: every hop appends to whatever the previous sender wrote. It is
therefore honoured only when the **direct TCP peer** is a configured proxy (IP or CIDR), and then read with the
*rightmost untrusted hop* rule: walk the list from the right (the entry appended by the nearest proxy) towards
the left, skipping addresses that are themselves trusted proxies; the first address that is not a trusted proxy
is the client. Anything to its left was written by that client and is ignored, so prepending fake entries does
not help an attacker choose their identity. Details:

* peer not trusted (or ``trusted_proxies`` empty, the default) -> the peer address; the header is ignored;
* every hop trusted -> the leftmost hop (the request originated inside the proxy tier);
* a malformed hop is reached -> stop and keep the last valid (trusted) hop: a trusted proxy produced garbage, so
  nothing to its left is credible;
* at most :data:`MAX_FORWARDED_HOPS` entries are examined (bounded work on oversized headers);
* IPv4-mapped IPv6 addresses (``::ffff:203.0.113.7``) are normalised to IPv4; ``[v6]:port`` and ``v4:port`` forms
  are accepted. Multiple ``X-Forwarded-For`` headers are concatenated in order (RFC 9110 s5.3).

Entries of ``trusted_proxies`` that are not valid IPs/CIDRs, or that trust every address (``/0``), are a
configuration error: the application refuses to start (fail closed).

Uses
----
* **Rate limiting** keys on :func:`rate_limit_key`: the full address for IPv4, the ``/64`` network for IPv6 (one
  subscriber typically controls a whole /64, so per-address IPv6 buckets would be trivially rotated).
* **Audit and logs** record :func:`network_label` - the ``/24`` (IPv4) or ``/48`` (IPv6) network - never the
  full address: the audit chain is immutable and kept indefinitely, and a full IP address is personal data
  (CJEU C-582/14 *Breyer*) that could then never be erased. The network still supports investigation
  ("were these failures from one network?") at a small fraction of the identifiability.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence

from paycheck.errors import ConfigurationError

MAX_FORWARDED_HOPS = 32
IPV4_LABEL_PREFIX = 24
IPV6_LABEL_PREFIX = 48
IPV6_RATE_LIMIT_PREFIX = 64

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_address(text: str | None) -> Address | None:
    """Parse one address (``203.0.113.7``, ``2001:db8::1``, ``[2001:db8::1]:443``, ``203.0.113.7:443``)."""
    if text is None:
        return None
    value = text.strip().strip('"')
    if not value or len(value) > 64:
        return None
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return None
        value = value[1:end]
    elif value.count(":") == 1 and "." in value:  # IPv4 with a port
        value = value.split(":", 1)[0]
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return address.ipv4_mapped
        if address.scope_id:
            return ipaddress.IPv6Address(int(address))  # drop the zone index
    return address


class TrustedProxies:
    """The parsed ``Settings.trusted_proxies`` allow-list."""

    def __init__(self, entries: Iterable[str]) -> None:
        networks: list[Network] = []
        for entry in entries:
            try:
                network = ipaddress.ip_network(entry.strip(), strict=False)
            except ValueError as exc:
                raise ConfigurationError(detail=f"invalid trusted_proxies entry {entry!r}") from exc
            if network.prefixlen == 0:
                raise ConfigurationError(detail="trusted_proxies must not trust every address (/0)")
            networks.append(network)
        self.networks: tuple[Network, ...] = tuple(networks)

    def __bool__(self) -> bool:
        return bool(self.networks)

    def is_trusted(self, address: Address | None) -> bool:
        if address is None:
            return False
        return any(address.version == network.version and address in network for network in self.networks)

    def client_address(self, peer: str | None, forwarded_for: Sequence[str] = ()) -> str:
        """The client address of a request whose direct peer is ``peer`` (see the module docstring).

        A peer that is not an IP address (test clients, Unix sockets) is returned verbatim.
        """
        peer_address = parse_address(peer)
        if peer_address is None:
            return peer or "unknown"
        if not self.is_trusted(peer_address) or not forwarded_for:
            return str(peer_address)
        hops = [hop for header in forwarded_for for hop in header.split(",") if hop.strip()]
        candidate: Address = peer_address
        for raw in reversed(hops[-MAX_FORWARDED_HOPS:]):
            hop = parse_address(raw)
            if hop is None:
                break
            candidate = hop
            if not self.is_trusted(hop):
                return str(hop)
        return str(candidate)


def network_label(address: str | None) -> str | None:
    """``203.0.113.0/24`` / ``2001:db8:1234::/48`` for an address, ``None`` for anything that is not one."""
    parsed = parse_address(address)
    if parsed is None:
        return None
    prefix = IPV4_LABEL_PREFIX if parsed.version == 4 else IPV6_LABEL_PREFIX
    return str(ipaddress.ip_network(f"{parsed}/{prefix}", strict=False))


def rate_limit_key(address: str) -> str:
    """Bucket key: the IPv4 address itself, the /64 network for IPv6, the raw string otherwise."""
    parsed = parse_address(address)
    if parsed is None:
        return address
    if parsed.version == 6:
        return str(ipaddress.ip_network(f"{parsed}/{IPV6_RATE_LIMIT_PREFIX}", strict=False))
    return str(parsed)
