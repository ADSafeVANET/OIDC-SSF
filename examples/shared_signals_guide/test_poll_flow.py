# Copyright (c) 2021 Cisco Systems, Inc. and its affiliates
# All rights reserved.
# Use of this source code is governed by a BSD 3-Clause License
# that can be found in the LICENSE file.

import json
import os
from urllib.parse import urljoin

import jwt
import requests


BASE_URL = os.environ.get("SSF_TRANSMITTER_URL", "https://localhost/")
AUDIENCE = os.environ.get("SSF_AUDIENCE", "https://receiver.example.com")
SUBJECT = {
    "format": "email",
    "email": os.environ.get("SSF_SUBJECT_EMAIL", "user@example.com"),
}
VERIFY_TLS = os.environ.get("SSF_VERIFY_TLS", "false").lower() == "true"


def main() -> None:
    session = requests.Session()
    session.verify = VERIFY_TLS
    response = session.get(urljoin(BASE_URL, ".well-known/ssf-configuration"))
    response.raise_for_status()
    transmitter = response.json()

    registration = session.post(
        urljoin(BASE_URL, "register"), json={"audience": AUDIENCE}
    )
    registration.raise_for_status()
    token = registration.json()["token"]
    auth = {"Authorization": f"Bearer {token}"}

    config_response = session.get(
        transmitter["configuration_endpoint"],
        headers=auth,
        params={"stream_id": token},
    )
    config_response.raise_for_status()
    stream = config_response.json()

    update_response = session.post(
        transmitter["configuration_endpoint"],
        headers=auth,
        json={
            "stream_id": stream["stream_id"],
            "events_requested": [
                "https://schemas.openid.net/secevent/risc/event-type/"
                "credential-compromise"
            ],
            "delivery": {"method": "urn:ietf:rfc:8936"},
            "description": "SSF 1.1 local polling example",
        },
    )
    update_response.raise_for_status()
    stream = update_response.json()

    subject_response = session.post(
        transmitter["add_subject_endpoint"],
        headers=auth,
        json={
            "stream_id": stream["stream_id"],
            "subject": SUBJECT,
            "verified": True,
        },
    )
    subject_response.raise_for_status()

    event_response = session.post(
        urljoin(BASE_URL, "trigger-event"),
        json={"event_type": "credential-compromise", "subject": SUBJECT},
    )
    event_response.raise_for_status()

    poll_url = os.environ.get("SSF_POLL_URL", stream["delivery"]["endpoint_url"])
    poll_response = session.post(
        poll_url,
        headers=auth,
        json={"maxEvents": 10, "returnImmediately": True},
    )
    poll_response.raise_for_status()
    sets = poll_response.json()["sets"]
    if not sets:
        raise RuntimeError("No SET was returned by the transmitter poll endpoint")

    jwks_response = session.get(transmitter["jwks_uri"])
    jwks_response.raise_for_status()
    jwks = jwks_response.json()
    decoded_sets = []
    for encoded_set in sets.values():
        header = jwt.get_unverified_header(encoded_set)
        if header.get("typ") != "secevent+jwt":
            raise ValueError("SET did not use the required explicit JOSE type")
        key_data = next(
            key for key in jwks["keys"] if key.get("kid") == header.get("kid")
        )
        decoded = jwt.decode(
            encoded_set,
            key=jwt.PyJWK(key_data).key,
            algorithms=[header["alg"]],
            issuer=transmitter["issuer"],
            audience=AUDIENCE,
        )
        if "sub_id" not in decoded or "sub" in decoded or "exp" in decoded:
            raise ValueError("SET does not satisfy the SSF 1.1 subject/claim rules")
        decoded_sets.append(decoded)

    ack_response = session.post(
        poll_url,
        headers=auth,
        json={
            "acks": list(sets),
            "maxEvents": 0,
            "returnImmediately": True,
        },
    )
    ack_response.raise_for_status()
    print(json.dumps(decoded_sets, indent=2))
    print(f"Acknowledged {len(sets)} SET(s) for stream {stream['stream_id']}")


if __name__ == "__main__":
    main()
