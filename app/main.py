from __future__ import annotations

import pandas as pd
import streamlit as st

from app.auth import authenticate_user
from app.database import get_connection, init_db
from app.scan_service import save_real_scan
from app.validation import validate_private_network

init_db()

st.set_page_config(
    page_title="IoT Risk Assessment",
    page_icon="🔐",
    layout="wide",
)


def show_login_page() -> None:
    st.title("IoT Security Monitoring")
    st.subheader("Login")

    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Login")

    if submitted:
        user = authenticate_user(username.strip(), password)

        if user is None:
            st.error("Invalid username, password, or inactive account.")
        else:
            st.session_state["user"] = user
            st.rerun()


def require_admin() -> bool:
    user = st.session_state["user"]

    if user["role"] != "admin":
        st.error("Access denied. Administrator permission is required.")
        return False

    return True


if "user" not in st.session_state:
    show_login_page()
    st.stop()


user = st.session_state["user"]

st.sidebar.success(f"Logged in as: {user['username']}")
st.sidebar.caption(f"Role: {user['role'].title()}")

if st.sidebar.button("Logout"):
    del st.session_state["user"]
    st.rerun()

st.sidebar.header("Navigation")

available_pages = [
    "Dashboard",
    "Device Inventory",
    "Scan History",
    "Export Reports",
]

if user["role"] == "admin":
    available_pages.extend(
        [
            "Scan",
            "Administration",
        ]
    )

page = st.sidebar.radio("Select page", available_pages)

if page == "Dashboard":
    st.title("IoT Security Monitoring Dashboard")

    with get_connection() as connection:
        device_count = connection.execute(
            "SELECT COUNT(*) AS total FROM device_observation"
        ).fetchone()["total"]

        high_count = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM risk_assessment
            WHERE risk_level = 'high'
            """
        ).fetchone()["total"]

        medium_count = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM risk_assessment
            WHERE risk_level = 'medium'
            """
        ).fetchone()["total"]

        low_count = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM risk_assessment
            WHERE risk_level = 'low'
            """
        ).fetchone()["total"]

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Devices", device_count)
    col2.metric("High Risk", high_count)
    col3.metric("Medium Risk", medium_count)
    col4.metric("Low Risk", low_count)

    if device_count == 0:
        st.info("No scan results are available yet.")


elif page == "Device Inventory":
    st.title("Device Inventory")

    with get_connection() as connection:
        devices = connection.execute(
            """
            SELECT
                d.device_id,
                s.scan_id,
                s.target_range,
                s.completed_at,
                d.ip_address,
                d.mac_address,
                d.vendor,
                d.device_type,
                d.identity_confidence,
                GROUP_CONCAT(
                    so.port || '/' || so.protocol || ' ' ||
                    COALESCE(so.service_name, 'unknown'),
                    ', '
                ) AS services,
                r.risk_level AS rule_risk,
                r.confidence AS rule_confidence,
                r.explanation AS rule_explanation,
                m.predicted_risk AS ml_risk,
                m.confidence AS ml_confidence,
                m.model_version
            FROM device_observation AS d
            JOIN scan AS s
                ON d.scan_id = s.scan_id
            LEFT JOIN service_observation AS so
                ON d.device_id = so.device_id
            LEFT JOIN risk_assessment AS r
                ON d.device_id = r.device_id
            LEFT JOIN model_prediction AS m
                ON d.device_id = m.device_id
            GROUP BY d.device_id
            ORDER BY d.device_id DESC
            """
        ).fetchall()

    if not devices:
        st.info("No devices have been discovered yet.")
    else:
        rows = [dict(device) for device in devices]
        dataframe = pd.DataFrame(rows)

        st.dataframe(
            dataframe,
            use_container_width=True,
            hide_index=True,
        )


elif page == "Scan History":
    st.title("Scan History")

    with get_connection() as connection:
        scans = connection.execute(
            """
            SELECT
                s.scan_id,
                s.target_range,
                s.scan_mode,
                s.status,
                s.started_at,
                s.completed_at,
                u.username AS created_by
            FROM scan AS s
            JOIN user_account AS u
                ON s.created_by = u.user_id
            ORDER BY s.scan_id DESC
            """
        ).fetchall()

    if not scans:
        st.info("No scan history is available yet.")
    else:
        rows = [dict(scan) for scan in scans]
        dataframe = pd.DataFrame(rows)

        st.dataframe(
            dataframe,
            use_container_width=True,
            hide_index=True,
        )


elif page == "Export Reports":
    st.title("Export Reports")

    with get_connection() as connection:
        report_rows = connection.execute(
            """
            SELECT
                s.scan_id,
                s.target_range,
                s.completed_at AS scan_time,
                u.username AS scanned_by,
                d.ip_address,
                d.mac_address,
                d.vendor,
                d.device_type,
                d.identity_confidence,
                GROUP_CONCAT(
                    so.port || '/' || so.protocol || ' ' ||
                    COALESCE(so.service_name, 'unknown'),
                    ', '
                ) AS services,
                r.risk_level,
                r.confidence AS risk_confidence,
                r.explanation,
                r.rule_version
            FROM scan AS s
            JOIN user_account AS u
                ON s.created_by = u.user_id
            JOIN device_observation AS d
                ON s.scan_id = d.scan_id
            LEFT JOIN service_observation AS so
                ON d.device_id = so.device_id
            LEFT JOIN risk_assessment AS r
                ON d.device_id = r.device_id
            GROUP BY d.device_id
            ORDER BY s.scan_id DESC, d.device_id ASC
            """
        ).fetchall()

    if not report_rows:
        st.info("No report data is available yet.")
    else:
        dataframe = pd.DataFrame([dict(row) for row in report_rows])

        st.dataframe(
            dataframe,
            use_container_width=True,
            hide_index=True,
        )

        csv_data = dataframe.to_csv(index=False).encode("utf-8")

        st.download_button(
            label="Download CSV Report",
            data=csv_data,
            file_name="iot_risk_report.csv",
            mime="text/csv",
        )


elif page == "Scan":
    st.title("Network Scan")

    if require_admin():
        st.warning(
            "Only scan networks that you own or are explicitly authorised to assess."
        )

        target_range = st.text_input(
            "Private IPv4 network range",
            value="172.28.0.0/24",
        )

        confirmed = st.checkbox("I confirm that I am authorised to scan this network.")

        if st.button("Run Lab Scan"):
            if not confirmed:
                st.error("You must confirm authorisation before scanning.")
            else:
                valid, validation_message = validate_private_network(target_range)

                if not valid:
                    st.error(validation_message)
                else:
                    try:
                        scan_id = save_real_scan(
                            user["user_id"],
                            target_range.strip(),
                        )

                        st.success(
                            f"Real scan completed successfully. Scan ID: {scan_id}"
                        )
                        st.info(
                            "This demonstration scans only the isolated Docker IoT lab network."
                        )
                        st.info("Return to Dashboard to view the updated results.")

                    except Exception as error:
                        st.error(f"Scan failed: {error}")


elif page == "Administration":
    st.title("Administration")

    if require_admin():
        st.info("User management and rule management will be added later.")