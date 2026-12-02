# Copyright (c) 2021 Cisco Systems, Inc. and its affiliates
# All rights reserved.
# Use of this source code is governed by a BSD 3-Clause License
# that can be found in the LICENSE file.

import json
from typing import Optional, TypeVar, Type, Union

from swagger_server.models import (
    Subject, SimpleSubject, ComplexSubject, Aliases,
    Account, DID, Email, IssSub, JwtID, Opaque,
    PhoneNumber, SamlAssertionID, IPAddresses)


SimpleSubjectType = TypeVar(
    'SimpleSubjectType',
    # TODO codegen this list somewhere with a custom template
    # (the list must be static, thus we can't refer to
    # SimpleSubject class at runtime)
    Account, DID, Email, IssSub, JwtID, Opaque,
    PhoneNumber, SamlAssertionID, IPAddresses,
)


def get_simple_subject(subject: Subject,
                       simple_subj_type:
                       Type[SimpleSubjectType]) -> Optional[SimpleSubjectType]:
    subj_root = subject.__root__
    if isinstance(subj_root, SimpleSubject):
        # return the simplesubject as long as it matches simple_subj_type
        simple_subj = subj_root.__root__
        return simple_subj if isinstance(simple_subj,
                                         simple_subj_type) else None
    elif isinstance(subj_root, Aliases):
        # iterate through all identifiers,
        # return the first that matches simple_subj_type
        return next(
            (i.__root__ for
                i in subj_root.identifiers
                if isinstance(i.__root__, simple_subj_type)),
            None
        )
    elif isinstance(subj_root, ComplexSubject):
        # iterate through all fields,
        # return the first that matches simple_subj_type
        return next(
            (subj.__root__ for subj in vars(subj_root).values()
                if isinstance(subj, SimpleSubject)
                and isinstance(subj.__root__, simple_subj_type)),
            None
        )
    else:
        return None


def subject_storage_key(subject: Union[Subject, str]) -> str:
    if isinstance(subject, str):
        return subject
    return subject.json(exclude_none=True, by_alias=True, sort_keys=True)


def subject_from_storage(value: str) -> Subject:
    try:
        subject_data = json.loads(value)
    except json.JSONDecodeError:
        subject_data = {"format": "email", "email": value}
    return Subject.parse_obj(subject_data)


def subjects_match(added: Subject, event_subject: Subject) -> bool:
    added_data = json.loads(added.json(exclude_none=True, by_alias=True))
    event_data = json.loads(event_subject.json(exclude_none=True, by_alias=True))
    if added_data.get("format") != "complex" or event_data.get("format") != "complex":
        return added_data == event_data

    fields = (set(added_data) | set(event_data)) - {"format"}
    return all(
        field not in added_data
        or field not in event_data
        or added_data[field] == event_data[field]
        for field in fields
    )
