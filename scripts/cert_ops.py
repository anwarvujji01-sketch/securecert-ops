import os
import json
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERTS_DIR = os.path.join(BASE_DIR, "certs")
ARTIFACTS_DIR = os.path.join(BASE_DIR, "artifacts")
DATA_DIR = os.path.join(BASE_DIR, "data")


def generate_test_cert(common_name, filename_prefix, days_valid):
    """Generates a self-signed test X.509 certificate and RSA private key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureCert Ops Lab"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    now = datetime.datetime.now(datetime.timezone.utc)
    if days_valid >= 0:
        not_before = now - datetime.timedelta(days=1)
        not_after = now + datetime.timedelta(days=days_valid)
    else:
        # Already expired certificate for testing alerts
        not_before = now + datetime.timedelta(days=days_valid - 30)
        not_after = now + datetime.timedelta(days=days_valid)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )

    key_path = os.path.join(CERTS_DIR, f"{filename_prefix}.key")
    cert_path = os.path.join(CERTS_DIR, f"{filename_prefix}.crt")

    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    return cert_path, key_path


def inspect_certificates():
    """Scans certs/ folder and flags expired or expiring-soon certificates."""
    results = []
    now = datetime.datetime.now(datetime.timezone.utc)

    for file in os.listdir(CERTS_DIR):
        if file.endswith(".crt"):
            path = os.path.join(CERTS_DIR, file)
            with open(path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())

            cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            expiry = cert.not_valid_after_utc
            days_left = (expiry - now).days

            if days_left < 0:
                status = "EXPIRED"
            elif days_left <= 30:
                status = "EXPIRING SOON"
            else:
                status = "VALID"

            results.append({
                "File": file,
                "Common Name": cn,
                "Serial Number": str(cert.serial_number)[:12] + "...",
                "Expiry Date": expiry.strftime("%Y-%m-%d"),
                "Days Left": days_left,
                "Status": status,
            })
    return results


def sign_artifact(artifact_path, key_path):
    """Signs a disposable test artifact using an RSA private key (SHA-256)."""
    with open(key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open(artifact_path, "rb") as f:
        data = f.read()

    signature = private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

    sig_path = artifact_path + ".sig"
    with open(sig_path, "wb") as f:
        f.write(signature)

    return sig_path


def verify_artifact(artifact_path, sig_path, cert_path):
    """Verifies an artifact's digital signature using the certificate's public key."""
    with open(cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
        public_key = cert.public_key()

    with open(artifact_path, "rb") as f:
        data = f.read()

    with open(sig_path, "rb") as f:
        signature = f.read()

    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def init_sample_data():
    """Creates initial synthetic PKI requests, audit logs, and test certificates."""
    os.makedirs(CERTS_DIR, exist_ok=True)
    os.makedirs(ARTIFACTS_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)

    # 1. Generate 3 sample certificates (Valid, Expiring Soon, Expired)
    if not os.path.exists(os.path.join(CERTS_DIR, "firmware_signer.crt")):
        generate_test_cert("api-gateway.lab.local", "api_gateway", days_valid=180)
        generate_test_cert("firmware-signer.lab.local", "firmware_signer", days_valid=12)
        generate_test_cert("legacy-portal.lab.local", "legacy_portal", days_valid=-5)

    # 2. Create a disposable test artifact & sign it
    artifact_file = os.path.join(ARTIFACTS_DIR, "firmware_v1.0_test.txt")
    if not os.path.exists(artifact_file):
        with open(artifact_file, "w") as f:
            f.write("SecureCert Ops Disposable Test Firmware Build v1.0\nStatus: Approved for Lab Signing\n")

        sign_artifact(
            artifact_file,
            os.path.join(CERTS_DIR, "firmware_signer.key"),
        )

    # 3. Synthetic PKI Request Queue (Jira-style tickets)
    requests_file = os.path.join(DATA_DIR, "requests.json")
    if not os.path.exists(requests_file):
        sample_requests = [
            {
                "Ticket ID": "PKI-101",
                "Requestor": "dev-team-alpha",
                "Common Name": "iot-edge-01.lab.local",
                "Request Type": "Enrollment",
                "Status": "Pending Approval",
                "SLA Hours": 24,
                "Checklist Verified": False,
                "Created Date": "2026-12-04",
            },
            {
                "Ticket ID": "PKI-102",
                "Requestor": "release-eng",
                "Common Name": "firmware-signer.lab.local",
                "Request Type": "Renewal",
                "Status": "In Progress",
                "SLA Hours": 12,
                "Checklist Verified": True,
                "Created Date": "2026-12-05",
            },
            {
                "Ticket ID": "PKI-103",
                "Requestor": "sec-ops",
                "Common Name": "legacy-portal.lab.local",
                "Request Type": "Revocation",
                "Status": "Pending Approval",
                "SLA Hours": 4,
                "Checklist Verified": False,
                "Created Date": "2026-12-06",
            },
            {
                "Ticket ID": "PKI-104",
                "Requestor": "cloud-infra",
                "Common Name": "api-gateway.lab.local",
                "Request Type": "Replacement",
                "Status": "Completed",
                "SLA Hours": 24,
                "Checklist Verified": True,
                "Created Date": "2026-12-01",
            },
        ]
        with open(requests_file, "w") as f:
            json.dump(sample_requests, f, indent=2)

    # 4. Initial Audit Log
    audit_file = os.path.join(DATA_DIR, "audit_log.json")
    if not os.path.exists(audit_file):
        sample_logs = [
            {
                "Timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "Action": "SYSTEM_INIT",
                "Actor": "Security_Ops_Analyst",
                "Details": "Initialized 3 test certificates and signed firmware_v1.0_test.txt",
            }
        ]
        with open(audit_file, "w") as f:
            json.dump(sample_logs, f, indent=2)


if __name__ == "__main__":
    init_sample_data()
    print("=== Certificate Expiry Inspection ===")
    for c in inspect_certificates():
        print(f"{c['Common Name']} | Expires: {c['Expiry Date']} | Days Left: {c['Days Left']} | Status: {c['Status']}")

    verified = verify_artifact(
        os.path.join(ARTIFACTS_DIR, "firmware_v1.0_test.txt"),
        os.path.join(ARTIFACTS_DIR, "firmware_v1.0_test.txt.sig"),
        os.path.join(CERTS_DIR, "firmware_signer.crt"),
    )
    print(f"\n=== Artifact Signature Verification ===\nfirmware_v1.0_test.txt -> {'VALID SIGNATURE' if verified else 'INVALID'}")