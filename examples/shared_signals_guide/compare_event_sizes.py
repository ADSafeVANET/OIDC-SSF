#!/usr/bin/env python3
"""Compare SET sizes of custom AUTO events with native CAEP/RISC events.

The script triggers every event accepted by /trigger-event on the example
transmitter and measures the resulting SET. It reports the signed JWT size,
the compact JSON payload size, and the size of the event-specific claim.
Custom events are compared with the native event median and mean. The AUTO
list contains the custom events implemented by the example transmitter; add
entries there as more custom events are implemented.

The transmitter and receiver from examples/docker-compose.yml must be running.
From this directory:

    python3 compare_event_sizes.py
    python3 compare_event_sizes.py --json event_sizes.json

SET validation requires PyJWT and cryptography, both listed in
requirements.txt.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import sys
import warnings
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import requests
from urllib3.exceptions import InsecureRequestWarning

from benchmark_push_vs_poll import (
    POLL_METHOD,
    SetValidator,
    _normalize_base_url,
    ack,
    add_subject,
    configure,
    delete_stream,
    discover,
    fetch_jwks,
    poll,
    register,
    trigger,
)

CAEP_BASE_URI = "https://schemas.openid.net/secevent/caep/event-type"
RISC_BASE_URI = "https://schemas.openid.net/secevent/risc/event-type"
AUTO_BASE_URI = "https://schemas.openid.net/secevent/auto/event-type"

CAEP_EVENTS = [
    "session-revoked",
    "token-claims-change",
    "credential-change",
    "assurance-level-change",
    "device-compliance-change",
]

RISC_EVENTS = [
    "account-purged",
    "account-disabled",
    "account-enabled",
    "identifier-changed",
    "identifier-recycled",
    "credential-compromise",
    "opt-in",
    "opt-out-initiated",
    "opt-out-cancelled",
    "opt-out-effective",
    "recovery-activated",
    "recovery-information-changed",
]

AUTO_EVENTS = [
    "device-compromise",
    "bus-authentication-anomaly",
    "ids-security-event",
    "v2x-misbehavior-notice",
    "credential-expiring",
]


def _events() -> List[Dict[str, str]]:
    events = []
    for event_type in CAEP_EVENTS:
        events.append({
            "event_type": event_type,
            "profile": "native",
            "uri": f"{CAEP_BASE_URI}/{event_type}",
        })
    for event_type in RISC_EVENTS:
        events.append({
            "event_type": event_type,
            "profile": "native",
            "uri": f"{RISC_BASE_URI}/{event_type}",
        })
    for event_type in AUTO_EVENTS:
        events.append({
            "event_type": event_type,
            "profile": "custom",
            "uri": f"{AUTO_BASE_URI}/{event_type}",
        })
    return events


def _compact_json_bytes(value: Any) -> int:
    encoded = json.dumps(
        value, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    return len(encoded)


@dataclass
class EventSize:
    event_type: str
    profile: str
    uri: str
    jwt_bytes: int
    payload_bytes: int
    event_bytes: int

    def as_dict(self) -> Dict[str, Any]:
        return {
            "event_type": self.event_type,
            "profile": self.profile,
            "uri": self.uri,
            "jwt_bytes": self.jwt_bytes,
            "payload_json_bytes": self.payload_bytes,
            "event_claim_json_bytes": self.event_bytes,
        }


def _collect_sizes(
    session: requests.Session,
    base_url: str,
    poll_url: str,
    token: str,
    subject: Dict[str, Any],
    validator: SetValidator,
    timeout: float,
) -> List[EventSize]:
    sizes = []
    for event in _events():
        trigger(
            session,
            base_url,
            subject,
            timeout,
            event_type=event["event_type"],
        )
        sets = poll(session, poll_url, token, timeout)
        if not sets:
            raise RuntimeError(
                f"No SET returned for {event['event_type']}"
            )
        jtis = []
        for encoded_set in sets.values():
            payload = validator.validate(encoded_set)
            jtis.append(payload["jti"])
            events = payload["events"]
            uri = next(iter(events))
            event_claim = events[uri]
            sizes.append(EventSize(
                event_type=event["event_type"],
                profile=event["profile"],
                uri=uri,
                jwt_bytes=len(encoded_set),
                payload_bytes=_compact_json_bytes(payload),
                event_bytes=_compact_json_bytes(event_claim),
            ))
        ack(session, poll_url, token, jtis, timeout)
    return sizes


def _native_median(sizes: List[EventSize], field: str) -> float:
    native = [
        getattr(size, field) for size in sizes if size.profile == "native"
    ]
    return statistics.median(native)


def _format_delta(value: int, reference: float) -> str:
    delta = value - reference
    return f"{delta:+.0f} B, {delta / reference * 100:+.1f}%"


def _print_table(sizes: List[EventSize]) -> None:
    native_values = [
        size.event_bytes for size in sizes if size.profile == "native"
    ]
    custom_values = [
        size.event_bytes for size in sizes if size.profile == "custom"
    ]
    native_median = statistics.median(native_values)
    native_mean = statistics.fmean(native_values)
    header = (
        "event type", "profile", "SET bytes", "SET JSON",
        "event claim", "vs native median"
    )
    print(
        f"{header[0]:<34} {header[1]:<8} {header[2]:>9} "
        f"{header[3]:>8} {header[4]:>11} {header[5]:>16}"
    )
    print("-" * 92)
    ordered = (
        sorted(
            (size for size in sizes if size.profile == "native"),
            key=lambda size: size.event_bytes,
        )
        + sorted(
            (size for size in sizes if size.profile == "custom"),
            key=lambda size: size.event_bytes,
        )
    )
    for size in ordered:
        delta = size.event_bytes - native_median
        delta_pct = delta / native_median * 100.0
        print(
            f"{size.event_type:<34} {size.profile:<8} "
            f"{size.jwt_bytes:>9} {size.payload_bytes:>8} "
            f"{size.event_bytes:>11} "
            f"{delta:>+8.0f} B ({delta_pct:>+6.1f}%)"
        )
    print()
    print(
        "native event-claim: "
        f"min {min(native_values)} B, "
        f"median {native_median:.1f} B, "
        f"mean {native_mean:.1f} B, "
        f"max {max(native_values)} B"
    )
    print(
        "custom event-claim: "
        f"min {min(custom_values)} B, "
        f"median {statistics.median(custom_values):.1f} B, "
        f"mean {statistics.fmean(custom_values):.1f} B, "
        f"max {max(custom_values)} B"
    )
    for size in sizes:
        if size.profile == "custom":
            print(
                f"{size.event_type}: {size.event_bytes} bytes "
                f"({_format_delta(size.event_bytes, native_median)} "
                "vs median; "
                f"{_format_delta(size.event_bytes, native_mean)} vs mean)"
            )


def _write_json(path: str, sizes: List[EventSize]) -> None:
    payload = {
        "native_event_claim_median_bytes": _native_median(
            sizes, "event_bytes"
        ),
        "events": [size.as_dict() for size in sizes],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def _write_csv(path: str, sizes: List[EventSize]) -> None:
    fieldnames = list(sizes[0].as_dict())
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(size.as_dict() for size in sizes)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare custom and native SSF event sizes"
    )
    parser.add_argument(
        "--transmitter",
        default=os.environ.get("SSF_TRANSMITTER_URL", "https://localhost/"),
        help="Transmitter base URL (default: https://localhost/)",
    )
    parser.add_argument(
        "--poll-url",
        default=os.environ.get("SSF_POLL_URL"),
        help=(
            "Poll endpoint reachable from this host "
            "(default: <transmitter>/poll)"
        ),
    )
    parser.add_argument(
        "--audience",
        default=os.environ.get("SSF_AUDIENCE", "http://example_receiver"),
        help="Audience registered for the size stream",
    )
    parser.add_argument(
        "--timeout", type=float, default=10.0,
        help="HTTP timeout in seconds"
    )
    parser.add_argument(
        "--verify-tls", action="store_true",
        help="Verify the transmitter TLS certificate"
    )
    parser.add_argument(
        "--json", dest="json_path", help="Write results to JSON"
    )
    parser.add_argument(
        "--csv", dest="csv_path", help="Write results to CSV"
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    base_url = _normalize_base_url(args.transmitter)
    poll_url = args.poll_url or urljoin(base_url, "poll")
    if not args.verify_tls:
        warnings.simplefilter("ignore", InsecureRequestWarning)
    session = requests.Session()
    session.verify = args.verify_tls

    transmitter = discover(session, base_url, args.timeout)
    jwks = fetch_jwks(
        session, transmitter["jwks_uri"], args.timeout
    )
    validator = SetValidator(
        jwks,
        transmitter["issuer"],
        args.audience,
        transmitter.get("critical_subject_members", []),
    )

    token = register(session, base_url, args.audience, args.timeout)
    subject = {
        "format": "email",
        "email": "event-size-benchmark@example.com",
    }
    try:
        configure(
            session,
            transmitter["configuration_endpoint"],
            token,
            {"method": POLL_METHOD},
            args.timeout,
            events_requested=[event["uri"] for event in _events()],
        )
        add_subject(
            session,
            transmitter["add_subject_endpoint"],
            token,
            subject,
            args.timeout,
        )
        sizes = _collect_sizes(
            session,
            base_url,
            poll_url,
            token,
            subject,
            validator,
            args.timeout,
        )
    finally:
        delete_stream(
            session,
            transmitter["configuration_endpoint"],
            token,
            args.timeout,
        )

    _print_table(sizes)
    if args.json_path:
        _write_json(args.json_path, sizes)
    if args.csv_path:
        _write_csv(args.csv_path, sizes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
