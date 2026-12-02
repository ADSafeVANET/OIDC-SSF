# Testing the SSF 1.1 transmitter and receiver examples

These commands exercise this repository's educational services locally. The
`/register` and `/trigger-event` endpoints are demo helpers, not SSF endpoints;
the discovery, stream, subject, verification, push, and poll operations are
configured through the transmitter's advertised SSF endpoints. Do not expose
these services or use their development credentials in production.

## Start the services

From `examples/`, run:

```sh
docker compose up --build
```

The transmitter publishes HTTPS on `https://localhost` with a development
certificate. The receiver discovers it, registers a demo stream, configures
RFC 8935 push delivery, and subscribes to the sample email subject. Check
discovery in another terminal:

```sh
curl -k https://localhost/.well-known/ssf-configuration
```

The response advertises `spec_version: "1_1"`, the issuer, JWKS URI, stream
management endpoints, `critical_subject_members`, and the RFC 8935/8936
delivery-method URNs.

## Test push delivery and receiver SET validation

Follow receiver logs:

```sh
docker compose logs -f receiver
```

Request a verification event from the receiver:

```sh
curl http://localhost:5003/request_verification
```

The transmitter sends a SET to the receiver's push endpoint. The receiver
checks the `secevent+jwt` JOSE type, looks up the signing key using `kid`,
validates the signature, issuer, and audience, and checks SSF-specific claims,
including top-level `sub_id` and the absence of `sub` and `exp`.

To send a CAEP/RISC event for the subscribed subject, use the transmitter's
demo-only trigger endpoint:

```sh
curl -k https://localhost/trigger-event \
  -H 'Content-Type: application/json' \
  -d '{
    "event_type": "credential-compromise",
    "subject": {"format": "email", "email": "user@example.com"}
  }'
```

The event is pushed only if the stream is enabled, the subject is subscribed,
and `credential-compromise` is among the stream's delivered event types.
The SET has a top-level `sub_id`; the legacy CAEP/RISC `subject` member remains
in the event payload for compatibility with those event definitions.

## Test poll delivery, signature verification, and acknowledgments

The Python example performs discovery, obtains a demo bearer token, configures
an RFC 8936 poll stream, adds the sample subject, triggers an event, validates
the returned SET, and acknowledges it:

```sh
cd examples/shared_signals_guide
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
SSF_TRANSMITTER_URL=https://localhost/ \
SSF_POLL_URL=https://localhost/poll \
python test_poll_flow.py
```

`SSF_POLL_URL` overrides the endpoint URL advertised for the Docker network so
the script can reach the same transmitter from the host. Certificate
verification is disabled by default only for this local self-signed example;
set `SSF_VERIFY_TLS=true` when using a trusted TLS endpoint. Optional
`SSF_AUDIENCE` and `SSF_SUBJECT_EMAIL` environment variables select the demo
receiver audience and subject.

The script fails explicitly if discovery, configuration, event delivery,
signature/claim validation, or acknowledgment fails. The transmitter's poll
response uses the RFC 8936 shape (`sets` keyed by `jti`, plus `moreAvailable`).

## Subject and SET examples

A simple subject can be used as the top-level `sub_id`:

```json
{
  "sub_id": {
    "format": "email",
    "email": "user@example.com"
  }
}
```

A complex subject uses a `format` of `complex`; its members identify
attributes of the same principal:

```json
{
  "sub_id": {
    "format": "complex",
    "user": {"format": "email", "email": "user@example.com"},
    "device": {
      "format": "ip-addresses",
      "ip-addresses": ["192.0.2.14", "2001:db8::14"]
    }
  }
}
```

The example transmitter also accepts the SSF-defined `jwt_id`,
`saml_assertion_id`, and `ip-addresses` Subject Identifier formats, as well as
standard and agreed extension members in Complex Subjects.
