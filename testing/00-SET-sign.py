import time
import uuid
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

# 1. Generate an ECDSA Private/Public Key Pair (ES256)
private_key = ec.generate_private_key(ec.SECP256R1())
public_key = private_key.public_key()

# Export Private Key in PEM format (for reference/storage)
private_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

# 2. Build the VANET CAEP SET Claims Payload
now = int(time.time())
set_payload = {
    "iss": "https://rsu-042.traffic.local/",
    "jti": str(uuid.uuid4()),
    "iat": now,
    "aud": "https://tmc.traffic.local/caep-receiver",
    "txn": f"txn-vanet-{uuid.uuid4().hex[:8]}",
    "sub_id": {
        "format": "complex",
        "device": {
            "format": "iss_sub",
            "iss": "https://rsu-042.traffic.local/",
            "sub": "obu-vehicle-node-4092"
        },
        "tenant": {
            "format": "opaque",
            "id": "traffic-zone-highway-101"
        }
    },
    "events": {
        "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change": {
            "current_status": "not-compliant",
            "previous_status": "compliant",
            "initiating_entity": "policy",
            "reason_admin": {
                "en": "GNSS Location Spoofing & Anomalous Telemetry Detected by RSU-042"
            },
            "reason_user": {
                "en": "V2X node access revoked due to telemetry compliance failure."
            },
            "event_timestamp": now - 5
        }
    }
}

# 3. SET Header Parameter
# Standard SETs set 'typ' to 'secevent+jwt'
jwt_headers = {
    "typ": "secevent+jwt",
    "alg": "ES256"
}

# 4. Sign the Token
encoded_set = jwt.encode(
    payload=set_payload,
    key=private_key,
    algorithm="ES256",
    headers=jwt_headers
)

print("--- Generated Signed SET (JWT) ---")
print(encoded_set)

# 5. Verification Check (Receiver Side Validation)
decoded_payload = jwt.decode(
    encoded_set,
    key=public_key,
    algorithms=["ES256"],
    audience="https://tmc.traffic.local/caep-receiver"
)
print("\n--- Decoded & Verified SET Payload ---")
print(decoded_payload)