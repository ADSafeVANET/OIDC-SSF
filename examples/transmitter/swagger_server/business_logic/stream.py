# Copyright (c) 2021 Cisco Systems, Inc. and its affiliates
# All rights reserved.
# Use of this source code is governed by a BSD 3-Clause License
# that can be found in the LICENSE file.

from __future__ import annotations
from typing import Dict, List, Union, Any, Optional
import json
import logging

import requests
from requests.exceptions import RequestException

from swagger_server.business_logic.const import (
    MIN_VERIFICATION_INTERVAL, POLL_ENDPOINT, TRANSMITTER_ISSUER
)
from swagger_server.events import (
    SecurityEvent, SUPPORTED_EVENTS
)
import swagger_server.db as db
from swagger_server import jwt_encode
from swagger_server.models import (
    PollDeliveryMethod, PushDeliveryMethod,
    StreamConfiguration, Status, Subject
)
from swagger_server.errors import (
    SubjectNotInStream, TransmitterError
)

from swagger_server.utils import (
    subject_from_storage, subject_storage_key, subjects_match
)

DEFAULT_CONFIG = StreamConfiguration(
    iss=TRANSMITTER_ISSUER,
    aud=[],
    events_supported=SUPPORTED_EVENTS,
    events_requested=[],
    events_delivered=[],
    min_verification_interval=MIN_VERIFICATION_INTERVAL,
    delivery=PollDeliveryMethod(endpoint_url=POLL_ENDPOINT)
)

CONTROL_EVENT_TYPES = {
    "https://schemas.openid.net/secevent/ssf/event-type/verification",
    "https://schemas.openid.net/secevent/ssf/event-type/stream-updated",
}

READ_ONLY_CONFIG_FIELDS = {
    'stream_id',
    'iss',
    'aud',
    'events_supported',
    'events_delivered',
    'min_verification_interval'
}


class Stream:
    def __init__(self,
                 client_id: str,
                 aud: Union[str, List[str]],
                 status: Status = Status.enabled,
                 save: bool = True) -> None:
        self.client_id = client_id
        self.config = DEFAULT_CONFIG.copy(
            update={'aud': aud, 'stream_id': client_id}
        )
        self.status = status

        if save:
            self.save()

    def save(self) -> None:
        stream_data = dict(
            client_id=self.client_id,
            config=self.config.dict(),
            status=self.status.value
        )
        db.save_stream(self.client_id, json.dumps(stream_data))

    @classmethod
    def load(cls, client_id: str) -> Stream:
        stream_data = db.load_stream(client_id)
        new_stream = cls(
            client_id=stream_data["client_id"],
            aud=stream_data["config"]["aud"],
            status=Status(stream_data["status"]),
            save=False
        )
        new_stream.update_config(
            StreamConfiguration(**stream_data["config"]),
            save=False
        )
        return new_stream

    def delete(self) -> None:
        """
        Wipe out any subjects or SETs and
        revert the config to the default
        """
        db.delete_SETs(self.client_id)
        db.delete_subjects(self.client_id)

        # revert the stream to the default config
        audience = self.config.aud
        self.config = DEFAULT_CONFIG.copy(
            update={'aud': audience, 'stream_id': self.client_id}
        )
        self.save()

    def destroy(self) -> None:
        """Permanently delete this stream."""
        db.delete_stream(self.client_id)

    def update_config(self, new_config: StreamConfiguration,
                      save: bool = True) -> Stream:
        config = self.config.dict()
        _new_config = new_config.dict()

        for key in READ_ONLY_CONFIG_FIELDS:
            _new_config.pop(key, None)
        config.update(_new_config)

        supported = set(config['events_supported'] or [])
        requested = set(config['events_requested'] or [])

        config['events_delivered'] = list(supported.intersection(requested))
        if isinstance(new_config.delivery, PollDeliveryMethod):
            poll_endpoint = (
                self.config.delivery.endpoint_url
                if isinstance(self.config.delivery, PollDeliveryMethod)
                and self.config.delivery.endpoint_url
                else POLL_ENDPOINT
            )
            config['delivery'] = PollDeliveryMethod(
                endpoint_url=poll_endpoint
            )
        self.config = StreamConfiguration.parse_obj(config)
        if save:
            self.save()
        return self

    def update_config_v11(self, payload: Dict[str, Any],
                          replace: bool = False) -> StreamConfiguration:
        if payload.get("stream_id") != self.config.stream_id:
            raise TransmitterError(400, "stream_id is required and must match")

        read_only_fields = {
            "iss", "aud", "events_supported", "min_verification_interval",
            "inactivity_timeout",
        }
        for field in read_only_fields.intersection(payload):
            expected = self.config.dict().get(field)
            actual = payload[field]
            if field in {"iss", "aud"}:
                expected = str(expected) if expected is not None else expected
                if isinstance(expected, list):
                    expected = [str(value) for value in expected]
                if isinstance(actual, list):
                    actual = [str(value) for value in actual]
                elif actual is not None:
                    actual = str(actual)
            if actual != expected:
                raise TransmitterError(
                    400, f"Transmitter-supplied property {field} cannot be changed"
                )

        expected_delivered = [
            str(event) for event in self.config.events_delivered or []
        ]
        if "events_delivered" in payload and payload["events_delivered"] != expected_delivered:
            raise TransmitterError(
                400, "events_delivered does not match the current stream configuration"
            )

        receiver_fields = {
            "events_requested", "delivery", "description", "format"
        }
        changes = {
            key: value for key, value in payload.items()
            if key in receiver_fields
        }
        if replace:
            changes.setdefault("events_requested", [])
            changes.setdefault(
                "delivery",
                {"method": "urn:ietf:rfc:8936"},
            )
            changes.setdefault("description", None)
            changes.setdefault("format", None)

        updated = self.config.dict()
        updated.update(changes)
        updated["stream_id"] = self.config.stream_id
        new_config = StreamConfiguration.parse_obj(updated)
        self.update_config(new_config)
        return self.config

    def get_subject_status(self, subject: Union[str, Subject]) -> Status:
        return db.get_subject_status(
            self.client_id, subject_storage_key(subject)
        )

    def set_subject_status(self, subject: Union[str, Subject],
                           status: Status) -> None:
        db.set_subject_status(
            self.client_id, subject_storage_key(subject), status
        )

    def add_subject(self, subject: Union[str, Subject]) -> None:
        db.add_subject(self.client_id, subject_storage_key(subject))

    def remove_subject(self, subject: Union[str, Subject]) -> None:
        db.remove_subject(self.client_id, subject_storage_key(subject))

    def get_subjects(self) -> List[str]:
        return db.get_subjects(self.client_id)

    def process_SET(self, SET: SecurityEvent,
                    force_queue: bool = False) -> None:
        """Either push the SET or add it to the queue"""
        # make sure the SET is appropriate for this stream
        SET = SET.copy(deep=True)
        SET.iss = self.config.iss
        SET.aud = self.config.aud
        event_types = set(SET.events.dict(exclude_none=True, by_alias=True))
        if not (event_types & CONTROL_EVENT_TYPES) and not (
            event_types & set(self.config.events_delivered or [])
        ):
            return
        if self.status == Status.disabled:
            return
        if force_queue or self.status == Status.paused:
            self.queue_SET(SET)
            return

        # push or add to queue
        if isinstance(self.config.delivery, PushDeliveryMethod):
            if self.get_deliverable_SETs():
                self.flush_push_queue()
                if self.get_deliverable_SETs():
                    self.queue_SET(SET)
                    return
            self.push(SET)
        else:
            self.queue_SET(SET)

    def push(self, SET: SecurityEvent, save_on_error=True) -> bool:
        """Push a SET to the push endpoint. If error pushing and save_on_error
        is True, send SET to queue to be pushed by scheduled job
        """

        headers = {
            "Content-Type": "application/secevent+jwt",
            "Accept": "application/json"
        }

        if self.config.delivery.authorization_header:
            headers["Authorization"] = \
                self.config.delivery.authorization_header

        try:
            response = requests.post(
                self.config.delivery.endpoint_url,
                data=jwt_encode.encode_set(SET),
                headers=headers
            )

            response.raise_for_status()
            return True
        except RequestException as err:
            logging.error(
                f"Error pushing SET {SET.jti} to "
                f"{self.config.delivery.endpoint_url}: {err}."
                " Queuing SET for later delivery."
            )
            if save_on_error:
                self.queue_SET(SET)

            return False

    def queue_SET(self, SET: SecurityEvent) -> None:
        db.add_set(self.client_id, SET)

    def get_SETs(self,
                 max_events: Optional[int] = None) -> List[SecurityEvent]:
        return db.get_SETs(self.client_id, max_events)

    def count_SETs(self) -> int:
        return db.count_SETs(self.client_id)

    def ack_SETs(self, jtis: List[str]) -> None:
        db.delete_SETs(self.client_id, jtis)

    def flush_push_queue(self) -> None:
        if not isinstance(self.config.delivery, PushDeliveryMethod):
            return
        for event in self.get_deliverable_SETs():
            if not self.push(event, save_on_error=False):
                break
            self.ack_SETs([event.jti])

    def get_deliverable_SETs(
            self, max_events: Optional[int] = None) -> List[SecurityEvent]:
        deliverable = []
        for event in self.get_SETs():
            event_types = set(event.events.dict(exclude_none=True, by_alias=True))
            if event_types & CONTROL_EVENT_TYPES:
                deliverable.append(event)
                continue
            if self.get_subject_status_for_event(event.sub_id) == Status.enabled:
                deliverable.append(event)
        if max_events is not None:
            return deliverable[:max_events]
        return deliverable

    def get_subject_status_for_event(self, subject: Subject) -> Status:
        matching_statuses = []
        for subject_key in self.get_subjects():
            subscribed_subject = subject_from_storage(subject_key)
            if subjects_match(subscribed_subject, subject):
                matching_statuses.append(
                    self.get_subject_status(subject_key)
                )
        if Status.enabled in matching_statuses:
            return Status.enabled
        if Status.paused in matching_statuses:
            return Status.paused
        return Status.disabled

    def discard_subject_SETs(self, subject: Subject) -> None:
        jtis = [
            event.jti for event in self.get_SETs()
            if not set(event.events.dict(exclude_none=True, by_alias=True))
            & CONTROL_EVENT_TYPES
            and subjects_match(subject, event.sub_id)
        ]
        if jtis:
            self.ack_SETs(jtis)

    @staticmethod
    def broadcast_SET(SET: SecurityEvent) -> None:
        """Send an event to every stream"""
        # these cannot be verification events
        if SET.events.verification is not None:
            raise ValueError("Cannot broadcast Verification Events")

        # Supports all CAEP and RISC
        subject = SET.sub_id

        # broadcast to each stream
        for client_id in db.get_stream_ids():
            _stream = Stream.load(client_id)

            # Disabled streams do not transmit or retain events.
            if _stream.status == Status.disabled:
                continue

            paused_subject = False
            for added_subject_key in _stream.get_subjects():
                added_subject = subject_from_storage(added_subject_key)
                if not subjects_match(added_subject, subject):
                    continue
                try:
                    subject_status = _stream.get_subject_status(
                        added_subject_key
                    )
                except SubjectNotInStream:
                    continue
                if subject_status == Status.enabled:
                    _stream.process_SET(SET)
                    break
                if subject_status == Status.paused:
                    paused_subject = True
            else:
                if paused_subject:
                    _stream.process_SET(SET, force_queue=True)
