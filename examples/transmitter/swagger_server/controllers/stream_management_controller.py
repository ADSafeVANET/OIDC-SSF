# Copyright (c) 2021 Cisco Systems, Inc. and its affiliates
# All rights reserved.
# Use of this source code is governed by a BSD 3-Clause License
# that can be found in the LICENSE file.

import logging
from typing import Dict, Any, Optional, Tuple, Union

import connexion
from connexion import NoContent

from swagger_server import business_logic
from swagger_server.models import AddSubjectParameters  # noqa: E501
from swagger_server.models import RemoveSubjectParameters  # noqa: E501
from swagger_server.models import StreamConfiguration  # noqa: E501
from swagger_server.models import Subject  # noqa: E501
from swagger_server.models import UpdateStreamStatus  # noqa: E501
from swagger_server.models import VerificationParameters  # noqa: E501
from swagger_server.models import StreamStatus
from swagger_server.models import TransmitterConfiguration
from swagger_server.errors import StreamDoesNotExist, TransmitterError


log = logging.getLogger(__name__)


def _validate_stream_id(stream_id: Optional[str], client_id: str) -> None:
    if not stream_id:
        raise TransmitterError(400, "stream_id is required")
    if stream_id != client_id:
        raise StreamDoesNotExist()


def add_subject(token_info: Dict[str, str]) -> Tuple[Any, int]:  # noqa: E501
    """Add a Subject Member to a stream using the SSF 1.1 endpoint."""
    client_id = token_info['client_id']
    body = AddSubjectParameters.parse_obj(connexion.request.get_json())
    _validate_stream_id(body.stream_id, client_id)

    business_logic.add_subject(
        subject=body.subject, verified=body.verified, client_id=client_id
    )
    return NoContent, 200


def get_status(token_info: Dict[str, str],
               stream_id: str,
               subject: Optional[bytes] = None) -> Tuple[Any, int]:  # noqa: E501
    """Read an Event Stream's status using the SSF 1.1 Status Endpoint."""
    client_id = token_info['client_id']
    _validate_stream_id(stream_id, client_id)
    subject_parsed = Subject.parse_raw(subject) if subject else None
    return business_logic.get_status(subject=subject_parsed,
                                     client_id=client_id), 200


def remove_subject(token_info: Dict[str, str]) -> Tuple[Any, int]:  # noqa: E501
    """Remove a Subject Member from a stream; success returns 204."""
    client_id = token_info['client_id']
    body = RemoveSubjectParameters.parse_obj(connexion.request.get_json())
    _validate_stream_id(body.stream_id, client_id)

    business_logic.remove_subject(
        subject=body.subject, client_id=client_id
    )
    return NoContent, 204


def stream_post(token_info: Dict[str, str]) -> Tuple[StreamConfiguration, int]:  # noqa: E501
    """Legacy demo update; this does not implement SSF 1.1 stream creation.

    SSF 1.1 POST creates a stream and returns 201. This demo creates one
    stream per token through /register and retains POST here to update that
    existing stream. Use PATCH or PUT for SSF 1.1 configuration updates.
    """
    client_id = token_info['client_id']
    body = StreamConfiguration.parse_obj(connexion.request.get_json())
    _validate_stream_id(body.stream_id, client_id)

    new_config = business_logic.stream_post(body, client_id)
    return new_config, 200


def stream_patch(token_info: Dict[str, str]) -> Tuple[StreamConfiguration, int]:
    """Apply an SSF 1.1 partial stream configuration update."""
    client_id = token_info['client_id']
    payload = connexion.request.get_json()
    if not isinstance(payload, dict):
        raise TransmitterError(400, "Request body must be a JSON object")
    _validate_stream_id(payload.get("stream_id"), client_id)
    return business_logic.stream_patch(payload, client_id), 200


def stream_put(token_info: Dict[str, str]) -> Tuple[StreamConfiguration, int]:
    """Replace the receiver-supplied configuration properties (SSF 1.1)."""
    client_id = token_info['client_id']
    payload = connexion.request.get_json()
    if not isinstance(payload, dict):
        raise TransmitterError(400, "Request body must be a JSON object")
    _validate_stream_id(payload.get("stream_id"), client_id)
    return business_logic.stream_put(payload, client_id), 200


def stream_delete(token_info: Dict[str, str],
                  stream_id: str) -> Tuple[Any, int]:
    """Delete an Event Stream by stream_id; success returns 204."""
    client_id = token_info['client_id']
    _validate_stream_id(stream_id, client_id)
    business_logic.stream_delete(client_id=client_id)

    return NoContent, 204


def stream_get(token_info: Dict[str, str],
               stream_id: Optional[str] = None) -> Tuple[Any, int]:
    """Read a stream config; without stream_id return the stream list.

    This demo currently supports at most one stream per bearer token.
    """
    client_id = token_info['client_id']
    config = business_logic.stream_get(client_id=client_id)
    if stream_id is not None:
        _validate_stream_id(stream_id, client_id)
        return config, 200
    return [config], 200


def update_status(token_info: Dict[str, str]) -> Tuple[StreamStatus, int]:  # noqa: E501
    """Update an Event Stream's SSF 1.1 status."""
    client_id = token_info['client_id']
    body = UpdateStreamStatus.parse_obj(connexion.request.get_json())
    _validate_stream_id(body.stream_id, client_id)

    new_status = business_logic.update_status(
        status=body.status,
        subject=body.subject,
        reason=body.reason,
        client_id=client_id,
    )
    return new_status, 200


def verification_request(token_info: Dict[str, str]) -> Tuple[Any, int]:  # noqa: E501
    """Request that a verification event be sent over an Event Stream"""

    client_id = token_info['client_id']
    body = VerificationParameters.parse_obj(connexion.request.get_json())
    _validate_stream_id(body.stream_id, client_id)

    business_logic.verification_request(
        state=body.state, client_id=client_id
    )
    return NoContent, 204


def _well_known_ssf_configuration_get() -> Tuple[TransmitterConfiguration, int]:  # noqa: E501
    """Transmitter Configuration Request (without path)

    Return Transmitter Configuration information. # noqa: E501
    """
    config = business_logic._well_known_ssf_configuration_get(
        connexion.request.url_root
    )

    return config, 200


def _well_known_ssf_configuration_issuer_get(issuer: str) -> Tuple[TransmitterConfiguration, int]:  # noqa: E501
    """Transmitter Configuration Request (with path)

    Return Transmitter Configuration information (with support for specifying an issuer). # noqa: E501
    """
    config = business_logic._well_known_ssf_configuration_get(
        connexion.request.url_root, issuer=issuer
    )
    return config, 200
