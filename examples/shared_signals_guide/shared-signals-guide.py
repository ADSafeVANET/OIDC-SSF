# Copyright (c) 2021 Cisco Systems, Inc. and its affiliates
# All rights reserved.
# Use of this source code is governed by a BSD 3-Clause License
# that can be found in the LICENSE file.

import argparse
import os
from urllib.parse import urljoin


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the SSF 1.1 transmitter polling example"
    )
    parser.add_argument(
        "--host",
        default="https://localhost/",
        help="Transmitter base URL (default: https://localhost/)",
    )
    parser.add_argument(
        "--no-ssl",
        action="store_true",
        help="Disable TLS verification for a local self-signed certificate",
    )
    args = parser.parse_args()

    base_url = args.host
    if "://" not in base_url:
        base_url = f"https://{base_url}"
    if not base_url.endswith("/"):
        base_url += "/"
    os.environ["SSF_TRANSMITTER_URL"] = base_url
    os.environ["SSF_VERIFY_TLS"] = "false" if args.no_ssl else "true"

    if "localhost" in base_url or "127.0.0.1" in base_url:
        os.environ.setdefault("SSF_POLL_URL", urljoin(base_url, "poll"))

    from test_poll_flow import main as run_poll_flow

    run_poll_flow()


if __name__ == "__main__":
    main()
