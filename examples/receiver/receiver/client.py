# Copyright (c) 2021 Cisco Systems, Inc. and its affiliates
# All rights reserved.
# Use of this source code is governed by a BSD 3-Clause License
# that can be found in the LICENSE file.

import uuid
from typing import Dict, List, Mapping, Union, Any
from urllib.parse import urlsplit, urlunsplit
import requests
import jwt
from jwcrypto.jwk import JWKSet


def validate_set_payload(
        payload: Mapping[str, Any],
        critical_subject_members: List[str]) -> None:
    for claim in ("jti", "iat", "iss", "sub_id", "events"):
        if claim not in payload:
            raise jwt.InvalidTokenError(f"SSF SET is missing required claim {claim}")
    if "sub" in payload or "exp" in payload:
        raise jwt.InvalidTokenError("SSF SET MUST NOT contain sub or exp")
    if not isinstance(payload["sub_id"], dict) or not payload["sub_id"].get("format"):
        raise jwt.InvalidTokenError("SSF SET sub_id must be a Subject Member")
    events = payload["events"]
    if not isinstance(events, dict) or len(events) != 1:
        raise jwt.InvalidTokenError("SSF SET events must contain exactly one event")

    sub_id = payload["sub_id"]
    if sub_id.get("format") == "complex":
        supported_members = {
            "application", "device", "group", "org_unit",
            "session", "tenant", "user",
        }
        unsupported = set(critical_subject_members).intersection(sub_id) - supported_members
        if unsupported:
            raise jwt.InvalidTokenError(
                "SSF SET contains unsupported critical subject members: "
                + ", ".join(sorted(unsupported))
            )


class TransmitterClient:
    """A class that holds information for interacting with the transmitter"""

    def __init__(self, transmitter_hostname: str, audience: str, bearer: str, verify: bool = True):
        self.transmitter_hostname = transmitter_hostname
        self.audience = audience
        self.bearer = bearer
        self.auth = {"Authorization": f"Bearer {bearer}"}
        self.verify = verify
        self.expected_verification_state = None

    def get_endpoints(self):
        parts = urlsplit(self.transmitter_hostname)
        path = parts.path.rstrip('/')
        if path:
            discovery_path = f'/.well-known/ssf-configuration{path}'
        else:
            discovery_path = '/.well-known/ssf-configuration'
        discovery_url = urlunsplit(
            (parts.scheme, parts.netloc, discovery_path, '', '')
        )
        ssf_config_response = requests.get(
            discovery_url, verify=self.verify)
        ssf_config_response.raise_for_status()
        self.ssf_config = ssf_config_response.json()
        if self.ssf_config.get("spec_version") != "1_1":
            raise ValueError(
                f"Expected SSF spec_version 1_1, got "
                f"{self.ssf_config.get('spec_version')!r}"
            )

    def get_jwks(self):
        jwks_response = requests.get(self.ssf_config["jwks_uri"], verify=self.verify)
        jwks_response.raise_for_status()
        self.jwks = JWKSet.from_json(jwks_response.text)

    def decode_body(self, body: Union[str, bytes]):
        header = jwt.get_unverified_header(body)
        if header.get("typ") != "secevent+jwt":
            raise jwt.InvalidTokenError("SSF SET must use typ=secevent+jwt")
        kid = header.get("kid")
        jwk = self.jwks.get_key(kid) if kid else None
        if jwk is None:
            raise jwt.InvalidTokenError(f"No signing key found for kid {kid}")
        if header.get("alg") != jwk["alg"]:
            raise jwt.InvalidAlgorithmError(
                "JOSE alg does not match the signing key"
            )
        payload = jwt.decode(
            jwt=body,
            key=jwt.PyJWK(jwk).key,
            algorithms=[jwk["alg"]],
            issuer=self.ssf_config["issuer"],
            audience=self.audience,
        )
        validate_set_payload(
            payload, self.ssf_config.get("critical_subject_members", [])
        )
        return payload

    def configure_stream(self, endpoint_url: str):
        """ Configure stream and return the current config """
        config_response = requests.post(
            url=self.ssf_config["configuration_endpoint"],
            verify=self.verify,
            json={
                'stream_id': self.bearer,
                'delivery': {
                    'method': 'urn:ietf:rfc:8935',
                    'endpoint_url': endpoint_url,
                },
                'events_requested': [
                    'https://schemas.openid.net/secevent/risc/event-type/'
                    'credential-compromise',
                    'https://schemas.openid.net/secevent/auto/event-type/'
                    'device-compromise',
                    'https://schemas.openid.net/secevent/auto/event-type/'
                    'bus-authentication-anomaly',
                    'https://schemas.openid.net/secevent/auto/event-type/'
                    'ids-security-event',
                    'https://schemas.openid.net/secevent/auto/event-type/'
                    'v2x-misbehavior-notice',
                    'https://schemas.openid.net/secevent/auto/event-type/'
                    'credential-expiring',
                ]
            },
            headers=self.auth,
        )
        config_response.raise_for_status()
        self.stream_config = config_response.json()
        if self.stream_config["iss"] != self.ssf_config["issuer"]:
            raise ValueError("Transmitter returned a stream with a different issuer")

    def add_subject(self, subject: Dict[str, Any]):
        return requests.post(
            url=self.ssf_config["add_subject_endpoint"],
            verify=self.verify,
            json={
                'stream_id': self.stream_config["stream_id"],
                'subject': subject,
                'verified': True,
            },
            headers=self.auth
        )

    def request_verification(self):
        """ Request a single verification event """
        state = uuid.uuid4().hex
        self.expected_verification_state = state
        return requests.post(
            url=self.ssf_config["verification_endpoint"],
            verify=self.verify,
            json={
                'stream_id': self.stream_config["stream_id"],
                'state': state,
            },
            headers=self.auth,
        )

    def verification_state_matches(self, event: Dict[str, Any]) -> bool:
        verification_uri = (
            "https://schemas.openid.net/secevent/ssf/event-type/verification"
        )
        verification = event["events"].get(verification_uri)
        if verification is None:
            return True

        received_state = verification.get("state")
        expected_state = self.expected_verification_state
        if received_state != expected_state:
            return False
        self.expected_verification_state = None
        return True
