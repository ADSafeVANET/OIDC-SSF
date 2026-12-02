# Copyright (c) 2021 Cisco Systems, Inc. and its affiliates
# All rights reserved.
# Use of this source code is governed by a BSD 3-Clause License
# that can be found in the LICENSE file.

import os

MIN_VERIFICATION_INTERVAL = 60  # seconds

TRANSMITTER_ISSUER = "https://most-secure.com/"

POLL_ENDPOINT = os.environ.get("POLL_ENDPOINT", "https://localhost/poll")

VERIFICATION_EVENT_TYPE = "https://schemas.openid.net/secevent/ssf/event-type/verification"
