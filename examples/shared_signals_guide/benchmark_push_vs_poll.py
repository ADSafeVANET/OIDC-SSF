#!/usr/bin/env python3
"""Benchmark SSF 1.1 push (RFC 8935) versus poll (RFC 8936) delivery.

The script registers two isolated streams on the example transmitter. The push
stream delivers SETs to the example receiver, while the poll stream is queried
by this script. Both streams receive the same number of triggered events, and
the script reports per-event latency and throughput. Polled SETs are validated
(typing, signature, issuer, audience, and SSF claims) inside the timed region,
matching the receiver-side validation performed on the push path.

The example transmitter and receiver from examples/docker-compose.yml must be
running. From this directory:

    python3 benchmark_push_vs_poll.py --events 100 --warmup 10
    python3 benchmark_push_vs_poll.py --events 100 --json results.json

SET validation requires PyJWT and cryptography, both listed in
requirements.txt.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import uuid
import warnings
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import requests
from urllib3.exceptions import InsecureRequestWarning

import jwt

EVENT_TYPE = "device-compromise"
EVENT_URI = (
    "https://schemas.openid.net/secevent/auto/event-type/device-compromise"
)
PUSH_METHOD = "urn:ietf:rfc:8935"
POLL_METHOD = "urn:ietf:rfc:8936"


@dataclass
class PhaseResult:
    name: str
    latencies_ms: List[float] = field(default_factory=list)
    wall_seconds: float = 0.0

    def summary(self) -> Dict[str, Any]:
        values = sorted(self.latencies_ms)
        count = len(values)
        return {
            "count": count,
            "min_ms": values[0],
            "mean_ms": statistics.fmean(values),
            "p50_ms": _percentile(values, 50),
            "p95_ms": _percentile(values, 95),
            "p99_ms": _percentile(values, 99),
            "max_ms": values[-1],
            "throughput_events_per_second": (
                count / self.wall_seconds if self.wall_seconds else 0.0
            ),
        }


def _percentile(values: List[float], percentile: float) -> float:
    if len(values) == 1:
        return values[0]
    position = (len(values) - 1) * percentile / 100.0
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    weight = position - lower
    return values[lower] * (1.0 - weight) + values[upper] * weight


def _normalize_base_url(value: str) -> str:
    if "://" not in value:
        value = f"https://{value}"
    if not value.endswith("/"):
        value += "/"
    return value


def _get(
    session: requests.Session, url: str, timeout: float
) -> requests.Response:
    response = session.get(url, timeout=timeout)
    response.raise_for_status()
    return response


def _post(
    session: requests.Session, url: str, timeout: float, **kwargs: Any
) -> requests.Response:
    response = session.post(url, timeout=timeout, **kwargs)
    response.raise_for_status()
    return response


def discover(
    session: requests.Session, base_url: str, timeout: float
) -> Dict[str, Any]:
    url = urljoin(base_url, ".well-known/ssf-configuration")
    return _get(session, url, timeout).json()


REQUIRED_SET_CLAIMS = ("jti", "iat", "iss", "sub_id", "events")

COMPLEX_SUBJECT_MEMBERS = {
    "application", "device", "group", "org_unit",
    "session", "tenant", "user",
}


class SetValidator:
    """Validates polled SETs the way the example receiver validates pushes."""

    def __init__(
        self,
        jwks: Dict[str, Any],
        issuer: str,
        audience: str,
        critical_subject_members: List[str],
    ) -> None:
        self.issuer = issuer
        self.audience = audience
        self.critical_subject_members = critical_subject_members
        self.keys_by_kid = {
            key.get("kid"): key for key in jwks.get("keys", [])
        }

    def validate(self, encoded_set: str) -> Dict[str, Any]:
        header = jwt.get_unverified_header(encoded_set)
        if header.get("typ") != "secevent+jwt":
            raise ValueError("SET must use typ=secevent+jwt")
        kid = header.get("kid")
        key_data = self.keys_by_kid.get(kid)
        if key_data is None:
            raise ValueError(f"No signing key found for kid {kid}")
        if header.get("alg") != key_data.get("alg"):
            raise ValueError("JOSE alg does not match the signing key")
        payload = jwt.decode(
            encoded_set,
            key=jwt.PyJWK(key_data).key,
            algorithms=[key_data["alg"]],
            issuer=self.issuer,
            audience=self.audience,
        )
        self._validate_payload(payload)
        return payload

    def _validate_payload(self, payload: Dict[str, Any]) -> None:
        for claim in REQUIRED_SET_CLAIMS:
            if claim not in payload:
                raise ValueError(
                    f"SET is missing required claim {claim}"
                )
        if "sub" in payload or "exp" in payload:
            raise ValueError("SET MUST NOT contain sub or exp")
        sub_id = payload["sub_id"]
        if not isinstance(sub_id, dict) or not sub_id.get("format"):
            raise ValueError("sub_id must be a Subject Member")
        events = payload["events"]
        if not isinstance(events, dict) or len(events) != 1:
            raise ValueError("events must contain exactly one event")
        if sub_id.get("format") == "complex":
            unsupported = (
                set(self.critical_subject_members).intersection(sub_id)
                - COMPLEX_SUBJECT_MEMBERS
            )
            if unsupported:
                raise ValueError(
                    "unsupported critical subject members: "
                    + ", ".join(sorted(unsupported))
                )


def fetch_jwks(
    session: requests.Session, jwks_uri: str, timeout: float
) -> Dict[str, Any]:
    return _get(session, jwks_uri, timeout).json()


def validate_sets(
    sets: Dict[str, str], validator: SetValidator
) -> None:
    for encoded_set in sets.values():
        validator.validate(encoded_set)


def register(
    session: requests.Session, base_url: str, audience: str, timeout: float
) -> str:
    url = urljoin(base_url, "register")
    response = _post(session, url, timeout, json={"audience": audience})
    return response.json()["token"]


def configure(
    session: requests.Session,
    config_endpoint: str,
    token: str,
    delivery: Dict[str, Any],
    timeout: float,
    events_requested: Optional[List[str]] = None,
) -> Dict[str, Any]:
    response = _post(
        session,
        config_endpoint,
        timeout,
        headers={"Authorization": f"Bearer {token}"},
        json={
            "stream_id": token,
            "events_requested": events_requested or [EVENT_URI],
            "delivery": delivery,
            "description": "push-vs-poll benchmark",
        },
    )
    return response.json()


def add_subject(
    session: requests.Session,
    endpoint: str,
    token: str,
    subject: Dict[str, Any],
    timeout: float,
) -> None:
    _post(
        session,
        endpoint,
        timeout,
        headers={"Authorization": f"Bearer {token}"},
        json={"stream_id": token, "subject": subject, "verified": True},
    )


def trigger(
    session: requests.Session,
    base_url: str,
    subject: Dict[str, Any],
    timeout: float,
    event_type: str = EVENT_TYPE,
) -> None:
    url = urljoin(base_url, "trigger-event")
    _post(
        session,
        url,
        timeout,
        json={"event_type": event_type, "subject": subject},
    )


def poll(
    session: requests.Session,
    poll_url: str,
    token: str,
    timeout: float,
    max_events: int = 100,
) -> Dict[str, Any]:
    response = _post(
        session,
        poll_url,
        timeout,
        headers={"Authorization": f"Bearer {token}"},
        json={"maxEvents": max_events, "returnImmediately": True},
    )
    return response.json().get("sets", {})


def ack(
    session: requests.Session,
    poll_url: str,
    token: str,
    jtis: List[str],
    timeout: float,
) -> None:
    if not jtis:
        return
    _post(
        session,
        poll_url,
        timeout,
        headers={"Authorization": f"Bearer {token}"},
        json={"acks": jtis, "maxEvents": 0, "returnImmediately": True},
    )


def delete_stream(
    session: requests.Session,
    config_endpoint: str,
    token: str,
    timeout: float,
) -> None:
    response = session.delete(
        config_endpoint,
        params={"stream_id": token},
        headers={"Authorization": f"Bearer {token}"},
        timeout=timeout,
    )
    if response.status_code not in (204, 404):
        response.raise_for_status()


def check_receiver(
    session: requests.Session, receiver_url: str, timeout: float
) -> None:
    try:
        session.get(receiver_url, timeout=timeout)
    except requests.RequestException as error:
        raise RuntimeError(
            f"The example receiver is not reachable at {receiver_url}: {error}"
        ) from error


def preflight_push(
    session: requests.Session,
    base_url: str,
    push_poll_url: str,
    token: str,
    subject: Dict[str, Any],
    timeout: float,
) -> None:
    trigger(session, base_url, subject, timeout)
    queued = poll(session, push_poll_url, token, timeout)
    if queued:
        ack(session, push_poll_url, token, list(queued), timeout)
        raise RuntimeError(
            "Push delivery failed: the transmitter queued the SET instead of "
            f"delivering it to {push_poll_url}. Check the receiver audience, "
            "the push endpoint URL, and the receiver logs."
        )


def preflight_poll(
    session: requests.Session,
    base_url: str,
    poll_url: str,
    token: str,
    subject: Dict[str, Any],
    validator: SetValidator,
    timeout: float,
) -> None:
    trigger(session, base_url, subject, timeout)
    sets = poll(session, poll_url, token, timeout)
    if not sets:
        raise RuntimeError("Poll delivery failed: no SET was returned")
    validate_sets(sets, validator)
    ack(session, poll_url, token, list(sets), timeout)


def run_push(
    session: requests.Session,
    base_url: str,
    subject: Dict[str, Any],
    events: int,
    warmup: int,
    timeout: float,
) -> PhaseResult:
    result = PhaseResult(name="push")
    for _ in range(warmup):
        trigger(session, base_url, subject, timeout)

    start = time.perf_counter()
    for _ in range(events):
        t0 = time.perf_counter()
        trigger(session, base_url, subject, timeout)
        t1 = time.perf_counter()
        result.latencies_ms.append((t1 - t0) * 1000.0)
    result.wall_seconds = time.perf_counter() - start
    return result


def run_poll(
    session: requests.Session,
    base_url: str,
    poll_url: str,
    token: str,
    subject: Dict[str, Any],
    events: int,
    warmup: int,
    validator: SetValidator,
    timeout: float,
) -> PhaseResult:
    result = PhaseResult(name="poll")
    for _ in range(warmup):
        trigger(session, base_url, subject, timeout)
        sets = poll(session, poll_url, token, timeout)
        validate_sets(sets, validator)
        ack(session, poll_url, token, list(sets), timeout)

    start = time.perf_counter()
    for _ in range(events):
        t0 = time.perf_counter()
        trigger(session, base_url, subject, timeout)
        sets = poll(session, poll_url, token, timeout)
        validate_sets(sets, validator)
        t1 = time.perf_counter()
        result.latencies_ms.append((t1 - t0) * 1000.0)
        ack(session, poll_url, token, list(sets), timeout)
    result.wall_seconds = time.perf_counter() - start
    return result


def format_table(results: Dict[str, Dict[str, Any]]) -> str:
    metrics = [
        ("count", "count", "d"),
        ("min_ms", "min (ms)", ".3f"),
        ("mean_ms", "mean (ms)", ".3f"),
        ("p50_ms", "p50 (ms)", ".3f"),
        ("p95_ms", "p95 (ms)", ".3f"),
        ("p99_ms", "p99 (ms)", ".3f"),
        ("max_ms", "max (ms)", ".3f"),
        ("throughput_events_per_second", "throughput (events/s)", ".3f"),
    ]
    header = f"{'metric':<30}{'push (RFC 8935)':>20}{'poll (RFC 8936)':>20}"
    lines = [header, "-" * len(header)]
    for key, label, fmt in metrics:
        push_value = results["push"][key]
        poll_value = results["poll"][key]
        if fmt == "d":
            lines.append(f"{label:<30}{push_value:>20d}{poll_value:>20d}")
        else:
            lines.append(
                f"{label:<30}{push_value:>20.3f}{poll_value:>20.3f}"
            )
    return "\n".join(lines)


def write_json(path: str, payload: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def write_csv(path: str, results: Dict[str, PhaseResult]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("phase,iteration,latency_ms\n")
        for phase, result in results.items():
            for index, latency in enumerate(result.latencies_ms, start=1):
                handle.write(f"{phase},{index},{latency:.6f}\n")


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark SSF 1.1 push versus poll delivery"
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
        "--receiver-url",
        default=os.environ.get("SSF_RECEIVER_URL", "http://localhost:5003"),
        help="Receiver URL used for the preflight check",
    )
    parser.add_argument(
        "--push-endpoint",
        default=os.environ.get(
            "SSF_PUSH_ENDPOINT", "http://receiver:5003/event"
        ),
        help="Push endpoint reachable from the transmitter container",
    )
    parser.add_argument(
        "--audience",
        default=os.environ.get("SSF_AUDIENCE", "http://example_receiver"),
        help="Audience registered for both benchmark streams",
    )
    parser.add_argument(
        "--events", type=int, default=50, help="Measured events per phase"
    )
    parser.add_argument(
        "--warmup", type=int, default=5, help="Warm-up events per phase"
    )
    parser.add_argument(
        "--timeout", type=float, default=10.0, help="HTTP timeout in seconds"
    )
    parser.add_argument(
        "--verify-tls",
        action="store_true",
        help="Verify the transmitter TLS certificate",
    )
    parser.add_argument(
        "--skip-push",
        action="store_true",
        help="Measure poll delivery only",
    )
    parser.add_argument(
        "--json", dest="json_path", help="Write results to JSON"
    )
    parser.add_argument(
        "--csv", dest="csv_path", help="Write latencies to CSV"
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.events < 1:
        raise SystemExit("--events must be at least 1")
    if args.warmup < 0:
        raise SystemExit("--warmup must not be negative")

    base_url = _normalize_base_url(args.transmitter)
    poll_url = args.poll_url or urljoin(base_url, "poll")
    if not args.verify_tls:
        warnings.simplefilter("ignore", InsecureRequestWarning)
    session = requests.Session()
    session.verify = args.verify_tls

    transmitter = discover(session, base_url, args.timeout)
    jwks = fetch_jwks(session, transmitter["jwks_uri"], args.timeout)
    validator = SetValidator(
        jwks,
        transmitter["issuer"],
        args.audience,
        transmitter.get("critical_subject_members", []),
    )

    push_token: Optional[str] = None
    poll_token: Optional[str] = None
    results: Dict[str, PhaseResult] = {}

    try:
        push_subject: Optional[Dict[str, Any]] = None
        if not args.skip_push:
            check_receiver(session, args.receiver_url, args.timeout)
            push_token = register(
                session, base_url, args.audience, args.timeout
            )
            configure(
                session,
                transmitter["configuration_endpoint"],
                push_token,
                {"method": PUSH_METHOD, "endpoint_url": args.push_endpoint},
                args.timeout,
            )
            push_subject = {
                "format": "email",
                "email": f"benchmark-push-{uuid.uuid4().hex}@example.com",
            }
            add_subject(
                session,
                transmitter["add_subject_endpoint"],
                push_token,
                push_subject,
                args.timeout,
            )

        poll_token = register(session, base_url, args.audience, args.timeout)
        configure(
            session,
            transmitter["configuration_endpoint"],
            poll_token,
            {"method": POLL_METHOD},
            args.timeout,
        )
        poll_subject = {
            "format": "email",
            "email": f"benchmark-poll-{uuid.uuid4().hex}@example.com",
        }
        add_subject(
            session,
            transmitter["add_subject_endpoint"],
            poll_token,
            poll_subject,
            args.timeout,
        )

        if push_token and push_subject:
            preflight_push(
                session,
                base_url,
                poll_url,
                push_token,
                push_subject,
                args.timeout,
            )
            results["push"] = run_push(
                session,
                base_url,
                push_subject,
                args.events,
                args.warmup,
                args.timeout,
            )

        preflight_poll(
            session,
            base_url,
            poll_url,
            poll_token,
            poll_subject,
            validator,
            args.timeout,
        )
        results["poll"] = run_poll(
            session,
            base_url,
            poll_url,
            poll_token,
            poll_subject,
            args.events,
            args.warmup,
            validator,
            args.timeout,
        )
    finally:
        if push_token:
            delete_stream(
                session,
                transmitter["configuration_endpoint"],
                push_token,
                args.timeout,
            )
        if poll_token:
            delete_stream(
                session,
                transmitter["configuration_endpoint"],
                poll_token,
                args.timeout,
            )

    summaries = {
        name: result.summary() for name, result in results.items()
    }
    print("=== SSF 1.1 delivery benchmark ===")
    print(f"transmitter: {base_url}")
    print(f"event type:  {EVENT_TYPE}")
    print(f"events:      {args.events} (warm-up {args.warmup})")
    if "push" in summaries:
        print(f"push target: {args.push_endpoint}")
    print(f"poll URL:    {poll_url}")
    print()
    if "push" in summaries and "poll" in summaries:
        print(format_table(summaries))
    else:
        for name, summary in summaries.items():
            print(name)
            for key, value in summary.items():
                print(f"  {key}: {value}")

    if args.json_path:
        payload = {
            "transmitter": base_url,
            "poll_url": poll_url,
            "push_endpoint": args.push_endpoint,
            "audience": args.audience,
            "event_type": EVENT_TYPE,
            "events": args.events,
            "warmup": args.warmup,
            "results": {
                name: {
                    "summary": summaries[name],
                    "latencies_ms": results[name].latencies_ms,
                }
                for name in results
            },
        }
        write_json(args.json_path, payload)
    if args.csv_path:
        write_csv(args.csv_path, results)

    return 0


if __name__ == "__main__":
    sys.exit(main())
