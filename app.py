import os
import json
import datetime
import pandas as pd
import streamlit as st
from scripts.cert_ops import (
    CERTS_DIR,
    ARTIFACTS_DIR,
    DATA_DIR,
    init_sample_data,
    inspect_certificates,
    generate_test_cert,
    sign_artifact,
    verify_artifact,
)

st.set_page_config(page_title="SecureCert Ops", page_icon="🔐", layout="wide")

# Ensure sample data exists
init_sample_data()

REQUESTS_FILE = os.path.join(DATA_DIR, "requests.json")
AUDIT_FILE = os.path.join(DATA_DIR, "audit_log.json")


def load_json(path):
    with open(path, "r") as f:
        return json.load(f)


def save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def add_audit_log(action, details, actor="Security_Ops_Analyst"):
    logs = load_json(AUDIT_FILE)
    logs.insert(0, {
        "Timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Action": action,
        "Actor": actor,
        "Details": details,
    })
    save_json(AUDIT_FILE, logs)


# Header
st.title("🔐 SecureCert Ops — PKI & Code Signing Operations Dashboard")
st.caption("Simulated Product Security Operations workflow for Certificate Lifecycle Management, Approval Checklists, and Code Signing Verification.")

# Top KPI Metrics
requests_data = load_json(REQUESTS_FILE)
certs_data = inspect_certificates()

pending_count = sum(1 for r in requests_data if r["Status"] in ["Pending Approval", "In Progress"])
expiring_count = sum(1 for c in certs_data if c["Status"] in ["EXPIRING SOON", "EXPIRED"])
completed_count = sum(1 for r in requests_data if r["Status"] == "Completed")
avg_sla = round(sum(r["SLA Hours"] for r in requests_data) / len(requests_data), 1) if requests_data else 0

col1, col2, col3, col4 = st.columns(4)
col1.metric("Pending / Active Requests", pending_count)
col2.metric("Expiring / Expired Certs", expiring_count)
col3.metric("Completed Requests", completed_count)
col4.metric("Avg Target SLA (Hours)", f"{avg_sla}h")

st.divider()

tab1, tab2, tab3, tab4 = st.tabs([
    "📋 PKI Request Queue",
    "📅 Certificate Expiry Monitor",
    "✍️ Code Signing & Verification",
    "🧾 Audit Logs",
])

# --- TAB 1: PKI REQUEST QUEUE ---
with tab1:
    st.subheader("Certificate Request Queue (Enrollment / Renewal / Replacement / Revocation)")
    df_req = pd.DataFrame(requests_data)
    st.dataframe(df_req, width="stretch", hide_index=True)

    st.markdown("### ✅ Process a Request (Approval Checklist)")
    open_tickets = [r["Ticket ID"] for r in requests_data if r["Status"] != "Completed"]

    if open_tickets:
        selected_id = st.selectbox("Select Ticket to Process", open_tickets)
        ticket = next(r for r in requests_data if r["Ticket ID"] == selected_id)

        st.info(f"**{ticket['Ticket ID']}** | Requestor: `{ticket['Requestor']}` | CN: `{ticket['Common Name']}` | Type: `{ticket['Request Type']}`")

        c1 = st.checkbox("1. Requestor identity & manager approval verified")
        c2 = st.checkbox("2. Common Name (CN) / Domain ownership validated")
        c3 = st.checkbox("3. No private key exposed in ticket attachments")

        if st.button("Approve & Mark Completed", type="primary"):
            if c1 and c2 and c3:
                for r in requests_data:
                    if r["Ticket ID"] == selected_id:
                        r["Status"] = "Completed"
                        r["Checklist Verified"] = True
                save_json(REQUESTS_FILE, requests_data)
                add_audit_log("REQUEST_APPROVED", f"Completed {selected_id} ({ticket['Request Type']} for {ticket['Common Name']})")
                st.success(f"{selected_id} marked as Completed and logged!")
                st.rerun()
            else:
                st.warning("Please complete all 3 approval checklist items before approving.")
    else:
        st.success("All requests in the queue are completed!")

    with st.expander("➕ Create New Simulated PKI Request"):
        with st.form("new_req_form"):
            req_user = st.text_input("Requestor Team", value="app-sec-team")
            req_cn = st.text_input("Common Name (CN)", value="payments-api.lab.local")
            req_type = st.selectbox("Request Type", ["Enrollment", "Renewal", "Replacement", "Revocation"])
            req_sla = st.selectbox("Target SLA (Hours)", [4, 12, 24, 48], index=2)
            submitted = st.form_submit_button("Submit Request")

            if submitted and req_cn.strip():
                new_id = f"PKI-{101 + len(requests_data)}"
                requests_data.append({
                    "Ticket ID": new_id,
                    "Requestor": req_user.strip(),
                    "Common Name": req_cn.strip(),
                    "Request Type": req_type,
                    "Status": "Pending Approval",
                    "SLA Hours": req_sla,
                    "Checklist Verified": False,
                    "Created Date": datetime.date.today().strftime("%Y-%m-%d"),
                })
                save_json(REQUESTS_FILE, requests_data)
                add_audit_log("REQUEST_CREATED", f"Created {new_id} ({req_type} for {req_cn})")
                st.success(f"Created ticket {new_id}!")
                st.rerun()

# --- TAB 2: CERTIFICATE EXPIRY MONITOR ---
with tab2:
    st.subheader("Local Test Certificates — Expiry Inspection")
    df_certs = pd.DataFrame(certs_data)

    def highlight_status(val):
        if val == "EXPIRED":
            return "background-color: #ffcccc; color: #900000; font-weight: bold"
        elif val == "EXPIRING SOON":
            return "background-color: #fff3cd; color: #856404; font-weight: bold"
        return "background-color: #d4edda; color: #155724; font-weight: bold"

    st.dataframe(df_certs.style.map(highlight_status, subset=["Status"]), width="stretch", hide_index=True)

    with st.expander("🛠️ Generate New Local Test Certificate"):
        with st.form("gen_cert_form"):
            new_cn = st.text_input("Common Name", value="test-service.lab.local")
            new_prefix = st.text_input("File Prefix (no spaces)", value="test_service")
            new_days = st.number_input("Validity (Days)", min_value=-30, max_value=365, value=90)
            gen_btn = st.form_submit_button("Generate Certificate")

            if gen_btn and new_cn.strip() and new_prefix.strip():
                generate_test_cert(new_cn.strip(), new_prefix.strip(), int(new_days))
                add_audit_log("CERT_GENERATED", f"Generated test cert {new_cn} valid for {new_days} days")
                st.success(f"Generated {new_prefix}.crt successfully!")
                st.rerun()

# --- TAB 3: CODE SIGNING & VERIFICATION ---
with tab3:
    st.subheader("Disposable Artifact Signing & Signature Verification")
    artifact_path = os.path.join(ARTIFACTS_DIR, "firmware_v1.0_test.txt")
    sig_path = artifact_path + ".sig"
    cert_path = os.path.join(CERTS_DIR, "firmware_signer.crt")
    key_path = os.path.join(CERTS_DIR, "firmware_signer.key")

    with open(artifact_path, "r") as f:
        current_content = f.read()

    st.text_area("Current Artifact Content (firmware_v1.0_test.txt)", current_content, height=100, disabled=True)

    b1, b2, b3 = st.columns(3)

    with b1:
        if st.button("🔍 Verify Signature", width="stretch"):
            is_valid = verify_artifact(artifact_path, sig_path, cert_path)
            if is_valid:
                st.success("✅ VALID SIGNATURE — Artifact integrity verified with firmware_signer.crt")
                add_audit_log("SIG_VERIFY_PASS", "Verified firmware_v1.0_test.txt: VALID")
            else:
                st.error("❌ INVALID SIGNATURE — Artifact was modified or signature mismatch!")
                add_audit_log("SIG_VERIFY_FAIL", "Verification failed for firmware_v1.0_test.txt")

    with b2:
        if st.button("⚠️ Simulate Tampering", width="stretch"):
            with open(artifact_path, "a") as f:
                f.write("UNAUTHORIZED_CHANGE_INJECTED\n")
            add_audit_log("TAMPER_SIMULATED", "Injected unauthorized change into firmware_v1.0_test.txt")
            st.warning("Artifact modified! Now click 'Verify Signature' to see verification fail.")
            st.rerun()

    with b3:
        if st.button("✍️ Reset & Re-Sign Artifact", width="stretch"):
            with open(artifact_path, "w") as f:
                f.write("SecureCert Ops Disposable Test Firmware Build v1.0\nStatus: Approved for Lab Signing\n")
            sign_artifact(artifact_path, key_path)
            add_audit_log("ARTIFACT_RESIGNED", "Reset and re-signed firmware_v1.0_test.txt")
            st.success("Artifact restored and re-signed!")
            st.rerun()

# --- TAB 4: AUDIT LOGS ---
with tab4:
    st.subheader("Operations Audit Trail")
    logs_data = load_json(AUDIT_FILE)
    st.dataframe(pd.DataFrame(logs_data), width="stretch", hide_index=True)