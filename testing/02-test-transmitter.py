import requests
import json

BASE_URL = "http://localhost:8000"  # Local SSF Transmitter address
AUTH_HEADER = {"Authorization": "Bearer 49e5e7785e4e4f688aa49e2585970370"}

def run_transmitter_test_flow():
    # Step 1: Discover Endpoints (.well-known/ssf-configuration)
    discovery_url = f"{BASE_URL}/.well-known/ssf-configuration"
    print(f"[12] Querying SSF Discovery Endpoint: {discovery_url}")
    disc_res = requests.get(discovery_url)
    if disc_res.status_code != 200:
        print(f"Discovery failed with code {disc_res.status_code}")
        return
    
    ssf_config = disc_res.json()
    print("Discovered endpoints successfully:")
    print(json.dumps(ssf_config, indent=2))

    # Step 2: Configure Event Stream
    config_endpoint = ssf_config["configuration_endpoint"]
    print(f"\n[13] Creating Stream at: {config_endpoint}")
    stream_req = {
        "delivery": {
            "method": "urn:ietf:rfc:8936",  # Polling delivery method
            "endpoint_url": None
        },
        "events_requested": [
            "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change"
        ],
        "description": "VANET Receiver PoC Stream"
    }
    
    stream_res = requests.post(config_endpoint, json=stream_req, headers=AUTH_HEADER)
    print(f"Stream Creation Status: {stream_res.status_code}")
    stream_config = stream_res.json()
    print(json.dumps(stream_config, indent=2))
    
    stream_id = stream_config.get("stream_id")
    poll_endpoint = stream_config.get("delivery", {}).get("endpoint_url")

    # Step 3: Add Vehicle Subject to Stream
    add_sub_endpoint = ssf_config["add_subject_endpoint"]
    print(f"\n[14] Adding Vehicle Subject at: {add_sub_endpoint}")
    sub_req = {
        "stream_id": stream_id,
        "subject": {
            "format": "complex",
            "device": {
                "format": "iss_sub",
                "iss": ssf_config.get("issuer"),
                "sub": "obu-vehicle-node-4092"
            }
        }
    }
    sub_res = requests.post(add_sub_endpoint, json=sub_req, headers=AUTH_HEADER)
    print(f"Add Subject Status: {sub_res.status_code}")

    # Step 4: Request Verification Event
    verif_endpoint = ssf_config["verification_endpoint"]
    print(f"\n[15] Triggering Verification Event at: {verif_endpoint}")
    verif_req = {
        "stream_id": stream_id,
        "state": "vanet-verification-test"
    }
    verif_res = requests.post(verif_endpoint, json=verif_req, headers=AUTH_HEADER)
    print(f"Verification Request Status: {verif_res.status_code}")

    # Step 5: Poll for Events
    if poll_endpoint:
        print(f"\n[16] Polling for Events at: {poll_endpoint}")
        poll_req = {
            "maxEvents": 10,
            "returnImmediately": True
        }
        poll_res = requests.post(poll_endpoint, json=poll_req, headers=AUTH_HEADER)
        print(f"Polling Status: {poll_res.status_code}")
        events = poll_res.json()
        print("Events Received:")
        print(json.dumps(events, indent=2))

        # Acknowledge received events if present
        if "sets" in events and events["sets"]:
            received_jtis = list(events["sets"].keys())
            print(f"\n[5] Acknowledging JTIs: {received_jtis}")
            ack_req = {
                "acks": received_jtis,
                "maxEvents": 0,
                "returnImmediately": True
            }
            ack_res = requests.post(poll_endpoint, json=ack_req, headers=AUTH_HEADER)
            print(f"Ack Status: {ack_res.status_code}")

if __name__ == "__main__":
    run_transmitter_test_flow()