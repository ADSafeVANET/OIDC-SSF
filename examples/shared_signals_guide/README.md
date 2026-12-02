This directory contains a runnable SSF 1.1 polling example. Start the
transmitter on port 443 on `localhost` ([see the README](../transmitter/README.md)).

From this directory, install the example dependencies and run:
```
python3 -m venv venv
source venv/bin/activate
pip3 install -r requirements.txt
python3 shared-signals-guide.py --no-ssl
```

`--no-ssl` ignores the local self-signed development certificate and should
only be used for local testing. The script discovers the transmitter, creates a
demo stream, sends a test event, validates the SET signature and SSF claims, and
acknowledges the event.

For both push and poll flows, see the [SSF 1.1 test guide](../ssf-1.1-testing.md).
