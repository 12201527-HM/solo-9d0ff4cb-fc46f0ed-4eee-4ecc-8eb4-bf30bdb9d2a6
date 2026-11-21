"""EDNS(0) payload handling and response sizing for UDP A queries.

The forwarder caches *full* upstream answers only. Whatever it sends back to a
client is derived from the full message at response time and fitted to that
client's advertised UDP payload size:

* a query without an OPT pseudo-record is a legacy 512-byte client and the
  response never carries OPT;
* a query with OPT advertises a payload size that is clamped up to the 512
  byte minimum (RFC 6891 §6.2.5);
* when the full answer does not fit, the response is made *parseable* (the
  question section always stays intact and whole RRs are dropped one by one)
  and the TC bit is set so the client can retry over TCP;
* truncation only changes the on-wire response; the cached record is never
  shortened.
"""
from __future__ import annotations

from dataclasses import dataclass

from dnslib import EDNS0, DNSRecord, QTYPE

# RFC 1035 §4.2.1: UDP messages carrying 512 octets or less need no EDNS.
MIN_UDP_PAYLOAD = 512


def qtype_of(rr) -> int:
    """Return the numeric qtype of an RR (parsed OPT records store it raw)."""
    return getattr(rr.rtype, "qtype", rr.rtype)


def is_opt(rr) -> bool:
    """True for EDNS OPT pseudo-records (built or parsed forms)."""
    return qtype_of(rr) == QTYPE.OPT or isinstance(rr.rdata, EDNS0)


@dataclass(frozen=True)
class ClientCapabilities:
    """What the requesting client can receive on UDP."""

    edns: bool
    udp_payload: int

    @property
    def limit(self) -> int:
        return self.udp_payload


def client_capabilities(request: DNSRecord) -> ClientCapabilities:
    """Extract the client's EDNS payload size from a parsed query.

    No OPT record -> legacy client, 512 byte limit, no OPT in the response.
    An advertised size below 512 is treated as 512 (RFC 6891).
    """
    opt = next((rr for rr in request.ar if is_opt(rr)), None)
    if opt is None:
        return ClientCapabilities(edns=False, udp_payload=MIN_UDP_PAYLOAD)
    advertised = int(opt.rclass or 0)
    return ClientCapabilities(
        edns=True,
        udp_payload=max(MIN_UDP_PAYLOAD, advertised),
    )


def _strip_opt(record: DNSRecord) -> None:
    record.ar = [rr for rr in record.ar if not is_opt(rr)]


def _ensure_opt(record: DNSRecord, udp_payload: int) -> None:
    """Make the additional section carry exactly one OPT of the given size."""
    _strip_opt(record)
    record.add_ar(EDNS0(udp_len=udp_payload))


def fit_to_client(
    record: DNSRecord,
    caps: ClientCapabilities,
) -> tuple[bytes, bool]:
    """Return ``(wire, truncated)`` for ``record`` fitted to the client.

    The passed record is mutated in place (it is always a per-response copy
    built by the caller). TTLs are assumed to have been adjusted already for
    cached answers. Authority and non-OPT additional RRs are dropped before
    answer RRs; whole answer RRs are removed from the end until the message
    fits, and TC is set whenever anything had to be removed.
    """
    if caps.edns:
        _ensure_opt(record, caps.udp_payload)
    else:
        _strip_opt(record)

    dropped_something = False
    # Keep authority/non-OPT additional RRs while the whole message fits; they
    # are part of the cached answer (e.g. the SOA on a cached NXDOMAIN). Only
    # when the payload limit is exceeded do we shed sections, least useful
    # first, so a truncated UDP response stays parseable and keeps as many
    # answer RRs as possible.
    if len(record.pack()) > caps.limit:
        record.auth = []
        record.ar = [rr for rr in record.ar if is_opt(rr)]
        dropped_something = True

    while record.rr and len(record.pack()) > caps.limit:
        record.rr.pop()
        dropped_something = True

    if dropped_something:
        record.header.tc = 1

    return record.pack(), dropped_something
