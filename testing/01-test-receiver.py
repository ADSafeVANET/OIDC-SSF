import requests
import time
import uuid
import jwt
from cryptography.hazmat.primitives.asymmetric import ec

def generate_signed_set(issuer: str, audience: str, private_key) -> str:
    now = int(time.time())
    payload = {
        "iss": issuer,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "aud": audience,
        "txn": f"txn-{uuid.uuid4().hex[:6]}",
        "sub_id": {
            "format": "complex",
            "device": {
                "format": "iss_sub",
                "iss": issuer,
                "sub": "obu-vehicle-node-4092"
            }
        },
        "events": {
            "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change": {
                "current_status": "not-compliant",
                "previous_status": "compliant",
                "event_timestamp": now
            }
        }
    }
    return jwt.encode(payload, private_key, algorithm="ES256", headers={"typ": "secevent+jwt"})

def test_push_receiver(receiver_url: str):
    # Setup key and token
    private_key = ec.generate_private_key(ec.SECP256R1())
    signed_jwt = generate_signed_set(
        issuer="https://rsu-042.traffic.local/",
        audience="https://tmc.traffic.local/caep-receiver",
        private_key=private_key
    )

    headers = {
        "Content-Type": "application/secevent+jwt",
        "Authorization": "Bearer test-receiver-bearer-token"
    }

    print(f"Pushing SET to Receiver at {receiver_url}...")
    try:
        response = requests.post(receiver_url, data=signed_jwt, headers=headers)
        print(f"Receiver Response Status: {response.status_code}")
        print(f"Receiver Response Body: {response.text}")
    except requests.exceptions.RequestException as e:
        print(f"Request failed: {e}")

if __name__ == "__main__":
    # Replace with your local or Dockerized receiver endpoint URL
    RECEIVER_ENDPOINT = "http://localhost:8080/events"
    test_push_receiver(RECEIVER_ENDPOINT)