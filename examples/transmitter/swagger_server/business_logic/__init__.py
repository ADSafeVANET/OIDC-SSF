# Copyright (c) 2021 Cisco Systems, Inc. and its affiliates
# All rights reserved.
# Use of this source code is governed by a BSD 3-Clause License
# that can be found in the LICENSE file.

import logging
import uuid
from typing import Any, List, Optional, Tuple, Union, Dict

from swagger_server.events import (
    Events, SecurityEvent, VerificationEvent
)
from swagger_server.business_logic.const import TRANSMITTER_ISSUER
from swagger_server.business_logic.stream import Stream
from swagger_server.business_logic.generate_event import (
    generate_security_event
)
from swagger_server.errors import (
    LongPollingNotSupported, TransmitterError
)
from swagger_server.models import (
   Status, StreamConfiguration, StreamStatus,
   Subject, TransmitterConfiguration, EventType
)

log = logging.getLogger(__name__)


def add_subject(subject: Subject,
                verified: Optional[bool],
                client_id: str) -> None:
    stream = Stream.load(client_id)
    stream.add_subject(subject)


def get_status(subject: Optional[Subject], client_id: str) -> StreamStatus:
    stream = Stream.load(client_id)

    if not subject:
        return StreamStatus(
            stream_id=stream.config.stream_id,
            status=stream.status,
        )

    return StreamStatus(
        stream_id=stream.config.stream_id,
        status=stream.get_subject_status(subject),
        subject=subject,
    )


def remove_subject(subject: Subject, client_id: str) -> None:
    stream = Stream.load(client_id)
    stream.remove_subject(subject)


def stream_post(stream_configuration: StreamConfiguration,
                client_id: str) -> StreamConfiguration:
    stream = Stream.load(client_id)

    stream = stream.update_config(stream_configuration)
    return stream.config


def stream_patch(payload: Dict[str, Any],
                 client_id: str) -> StreamConfiguration:
    stream = Stream.load(client_id)
    return stream.update_config_v11(payload, replace=False)


def stream_put(payload: Dict[str, Any],
               client_id: str) -> StreamConfiguration:
    stream = Stream.load(client_id)
    return stream.update_config_v11(payload, replace=True)


def stream_delete(client_id: str) -> None:
    stream = Stream.load(client_id)
    stream.destroy()
    return None


def stream_get(client_id: str) -> StreamConfiguration:
    return Stream.load(client_id).config


def update_status(status: Status,
                  subject: Optional[Subject],
                  reason: Optional[str],
                  client_id: str) -> StreamStatus:
    stream = Stream.load(client_id)

    if not subject:
        stream.status = status
        stream.save()
        if status == Status.disabled:
            pending_events = stream.get_SETs()
            if pending_events:
                stream.ack_SETs([event.jti for event in pending_events])
        elif status == Status.enabled:
            stream.flush_push_queue()
        return StreamStatus(
            stream_id=stream.config.stream_id,
            status=status,
            reason=reason,
        )

    stream.set_subject_status(subject, status)
    if status == Status.disabled:
        stream.discard_subject_SETs(subject)
    elif status == Status.enabled:
        stream.flush_push_queue()
    return StreamStatus(
        stream_id=stream.config.stream_id,
        status=status,
        subject=subject,
        reason=reason,
    )


def verification_request(state: Optional[str], client_id: str) -> None:
    stream = Stream.load(client_id)

    security_event = SecurityEvent(
        sub_id=Subject.parse_obj(
            {"format": "opaque", "id": stream.config.stream_id}
        ),
        events=Events(verification=VerificationEvent(state=state))
    )
    stream.process_SET(security_event)


def _well_known_ssf_configuration_get(
        url_root: str,
        issuer: Optional[str] = None) -> TransmitterConfiguration:
    return TransmitterConfiguration(
        spec_version='1_1',
        issuer=TRANSMITTER_ISSUER + (issuer if issuer else ''),
        jwks_uri=url_root + 'jwks.json',
        critical_subject_members=['user'],
        delivery_methods_supported=[
            'urn:ietf:rfc:8935',
            'urn:ietf:rfc:8936'
        ],
        configuration_endpoint=url_root + 'stream',
        status_endpoint=url_root + 'status',
        add_subject_endpoint=url_root + 'add-subject',
        remove_subject_endpoint=url_root + 'remove-subject',
        verification_endpoint=url_root + 'verification',
        default_subjects='NONE'
    )


def poll_request(max_events: Optional[int],
                 return_immediately: Optional[bool],
                 acks: Optional[List[str]],
                 client_id: str) -> Tuple[List[SecurityEvent], bool]:
    stream = Stream.load(client_id)

    if return_immediately is not None and not return_immediately:
        raise LongPollingNotSupported()

    if acks:
        acks = set(acks)
        stream.ack_SETs(acks)

    if stream.status != Status.enabled:
        return [], False

    available_events = stream.get_deliverable_SETs()
    queue_length = len(available_events)
    if max_events is None:
        max_events = queue_length

    more_available = queue_length > max_events

    return (
        available_events[:max_events] if max_events > 0 else [],
        more_available,
    )


def register(audience: Union[str, List[str]]) -> Dict[str, str]:
    client_id = uuid.uuid4().hex
    Stream(client_id, audience)
    return {'token': client_id}


def trigger_event(event_type: EventType, subject: Subject) -> None:
    security_event = generate_security_event(event_type, subject)
    if security_event is None:
        msg = f"invalid event_type:{event_type} (only CAEP and RISC supported)"
        raise TransmitterError(code=500, message=msg)

    # and broadcast it
    Stream.broadcast_SET(security_event)
