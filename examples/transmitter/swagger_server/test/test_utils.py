# Copyright (c) 2021 Cisco Systems, Inc. and its affiliates
# All rights reserved.
# Use of this source code is governed by a BSD 3-Clause License
# that can be found in the LICENSE file.

import pytest

from swagger_server.utils import (
    get_simple_subject, SimpleSubjectType, subjects_match
)
from swagger_server.models import Subject, SimpleSubject, ComplexSubject, Aliases, Email, DID, Account, IssSub, Opaque, PhoneNumber, JwtID


@pytest.mark.parametrize("expected_result, class_to_search, subject", [
    # test getting subject types that are present
    [Email(email="user@example.com"), Email,
        Subject.parse_obj({"format": "email", "email": "user@example.com"})],
    [PhoneNumber(phone_number="+12223334444"), PhoneNumber,
        Subject.parse_obj({"format": "phone_number", "phone_number": "+12223334444"})],
    [IssSub(iss="http://issuer.example.com/", sub="145234573"), IssSub,
        Subject.parse_obj({
            "tenant": {"format": "iss_sub", "iss": "http://issuer.example.com/", "sub": "145234573"},
            "user": {"format": "email", "email": "user@example.com"},
            "application": {"format": "opaque", "id": "123456789"}
        })],
    [Opaque(id="123456789"), Opaque,
        Subject.parse_obj({
            "tenant": {"format": "iss_sub", "iss": "http://issuer.example.com/", "sub": "145234573"},
            "user": {"format": "email", "email": "user@example.com"},
            "application": {"format": "opaque", "id": "123456789"}
        })],
    [Account(uri="acct:example.user@service.example.com"), Account,
        Subject.parse_obj({
            "identifiers": [
                {"format": "account", "uri": "acct:example.user@service.example.com"},
                {"format": "did", "url": "did:example:123456/did/url/path?versionId=1"},
                {"format": "email", "email": "user@example.com"},
                {"format": "iss_sub", "iss": "http://issuer.example.com/", "sub": "145234573"},
            ]
        })],
    [DID(url="did:example:123456/did/url/path?versionId=1"), DID,
        Subject.parse_obj({
            "identifiers": [
                {"format": "account", "uri": "acct:example.user@service.example.com"},
                {"format": "did", "url": "did:example:123456/did/url/path?versionId=1"},
                {"format": "email", "email": "user@example.com"},
                {"format": "iss_sub", "iss": "http://issuer.example.com/", "sub": "145234573"},
            ]
        })],
    # test returning None when subject type is not present
    [None, Account,
        Subject.parse_obj({"format": "phone_number", "phone_number": "+12223334444"})],
    [None, DID,
        Subject.parse_obj({
            "tenant": {"format": "iss_sub", "iss": "http://issuer.example.com/", "sub": "145234573"},
            "user": {"format": "email", "email": "user@example.com"},
            "application": {"format": "opaque", "id": "123456789"}
        })],
    [None, JwtID,
        Subject.parse_obj({
            "identifiers": [
                {"format": "account", "uri": "acct:example.user@service.example.com"},
                {"format": "did", "url": "did:example:123456/did/url/path?versionId=1"},
                {"format": "email", "email": "user@example.com"},
                {"format": "iss_sub", "iss": "http://issuer.example.com/", "sub": "145234573"},
            ]
        })],
])
def test_get_simple_subject(
        expected_result: SimpleSubjectType,
        class_to_search: type,
        subject: Subject
    ) -> None:
    assert get_simple_subject(subject, class_to_search) == expected_result


def test_ssf_1_1_complex_subject_supports_ip_and_extension_members() -> None:
    subject = Subject.parse_obj({
        "format": "complex",
        "user": {"format": "email", "email": "user@example.com"},
        "device": {
            "format": "ip-addresses",
            "ip-addresses": ["192.0.2.14", "2001:db8::14"],
        },
        "organization": {"format": "opaque", "id": "org-1"},
    })

    assert subject.__root__.format == "complex"
    assert subject.__root__.device.__root__.ip_addresses == [
        "192.0.2.14", "2001:db8::14"
    ]
    assert subject.__root__.organization.__root__.id == "org-1"


def test_ssf_1_1_complex_subject_rejects_non_subject_extension_member() -> None:
    with pytest.raises(ValueError):
        Subject.parse_obj({
            "format": "complex",
            "organization": {"not": "a subject identifier"},
        })


def test_ssf_1_1_complex_subject_matching_treats_undefined_members_as_wildcards() -> None:
    subscribed = Subject.parse_obj({
        "format": "complex",
        "tenant": {"format": "opaque", "id": "tenant-1"},
    })
    event_subject = Subject.parse_obj({
        "format": "complex",
        "tenant": {"format": "opaque", "id": "tenant-1"},
        "user": {"format": "email", "email": "user@example.com"},
    })
    mismatch = Subject.parse_obj({
        "format": "complex",
        "tenant": {"format": "opaque", "id": "tenant-2"},
        "user": {"format": "email", "email": "user@example.com"},
    })

    assert subjects_match(subscribed, event_subject)
    assert not subjects_match(subscribed, mismatch)
