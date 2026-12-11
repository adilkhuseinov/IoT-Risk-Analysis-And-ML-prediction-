"""Apply evidence-checked final-version updates to the existing Chapter 4 DOCX."""

from pathlib import Path

from docx import Document
from docx.shared import Inches


ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT.parent / "Sem-2/CHAPTER 4 - DESIGN AND IMPLEMENTATION.docx"
BACKUP = SOURCE.with_name("CHAPTER 4 - DESIGN AND IMPLEMENTATION.pre-finalisation.docx")


def main() -> None:
    if not BACKUP.exists():
        BACKUP.write_bytes(SOURCE.read_bytes())
    doc = Document(SOURCE)
    paragraphs = doc.paragraphs
    assert paragraphs[126].text == "4.5 Execution"
    assert paragraphs[143].text == "4.6 Screenshot"
    assert paragraphs[148].text == "4.7 Summary"

    replacement = {
        128: "The final implementation is a local Flask service-exposure assessment prototype running in the Ubuntu 26.04 ARM64 VM. Python and scikit-learn are installed in Ubuntu; the saved exposure model was trained from observations of isolated Docker service profiles. The containers emulate services and are neither physical IoT devices nor the model-training environment. A separate authorised Mac network-discovery exercise remains outside the Docker lab and has no assigned IoT device-risk labels.",
        129: "The application reads scan observations and rule assessments from the preserved SQLite database. Nmap XML, packet captures, Zeek logs, validation JSON, flow ledgers and hashes support the wider lab evidence review. Raw captures remain local under data/external/lab-captures/ or data/external/lan-scans/. Table 4.12 distinguishes the completed interface and lab checks from work outside this final version.",
        133: "The original isolated lab contains 23 fixed-IP Docker service profiles. Eight replicas represent accepted synthetic smart-home and industrial roles on six internal Docker networks. Boundary validation found 17 permitted and 20 denied TCP paths as expected. These results confirm configured network paths, not physical asset behaviour (data/scenario_boundary_validation_20261209.json).",
        134: "The integrated captures paired full configured-interface scans with five service rounds and five scripted function rounds in each context. Smart home covered seven IPs and eight expected open ports over 181.9 seconds; industrial IoT covered eight IPs and nine ports over 156.2 seconds. Across both contexts, 80 normal service operations and 75 function operations linked to 155 unique outer Zeek flows. The ledger contains 190 role-to-flow references because some messages cross two proposed roles. All six bridge captures reported zero drops (data/SCENARIO_INTEGRATED_WINDOW_VALIDATION.md; data/scenario_integrated_evidence_audit_20261209.json).",
        135: "The role functions used temporary workers, CGI state and fixed reading fixtures. SH-05 later supplied 12 numbered synthetic JSON status fixtures over 110.9 seconds, linked to 12 distinct HTTP/connection UIDs with zero reported drops (data/SCENARIO_SH05_STATUS_VALIDATION.md). These captures do not establish physical camera images, lock actions, production processes, controller logic or compromise. The integrated queue records partial coverage and uncertain traffic ground truth.",
        137: "The saved exposure model, scan-exposure-rf-v3-reviewed, used 21 human-reviewed scan-14 Docker profiles; two were excluded. Leave-one-profile-out evaluation classified 15/21 correctly (71.4%); High recall was 5/8, with three High profiles predicted Medium. The labels and features use the same observed service indicators, and repeated scans of the same profiles are not independent examples. This is an internal lab policy-reproduction result, not a real-device accuracy estimate (data/exposure_model_v3_metrics.json). The Ubuntu environment loaded the artifact with scikit-learn 1.9.1 and the seven saved feature columns in the recorded order.",
        138: "Eight synthetic role and impact assumptions, eight exposure proposals and eight combined-priority proposals were accepted only as drafts. The combined drafts comprise one High, two Medium and five Unknown. The subsequent assistant sufficiency review deferred final combined labels for all eight integrated rows; their human-decision and final-label fields remain blank (data/SCENARIO_INTEGRATED_ASSISTANT_SUFFICIENCY_REVIEW_20261210.csv; data/scenario_integrated_review_queue_20261209.csv). Public traffic-classifier attack labels remain separate and are not device-risk targets. No combined-risk model was trained or connected to Flask.",
        140: "The completed Flask interface has local bcrypt login, admin/viewer roles, session and CSRF controls, a configured private-IPv4 scan allowlist, scan-scoped overview and inventory, history, host evidence and CSV export. The Ubuntu copy retained its SQLite database and saved model files during deployment. Saved scan 14 contains 23 hosts. Both roles opened its overview, inventory, history and CSV; the viewer received 403 on the administrator scan page. Users select either the Rule priorities view or the Experimental ML exposure view. Counts, host details, filters and CSV exports contain only the selected result type. The v3 result appears only for a reviewed Docker lab IP whose current port/protocol/service signature matches the reviewed observation; excluded profiles, changed signatures and non-lab scans show Unavailable. Legacy risk_model.joblib database predictions are not presented as v3. PDF export, account administration and a final combined-risk dashboard are outside this final interface.",
        141: "A separate authorised Mac ARP scan covered the directly attached 10.100.64.0/20 network: 4,096 addresses and one unique responder, the gateway. Wireshark windows of 2,539 and 38 packets reported zero drops and showed only the Mac and gateway as local Ethernet sources. No additional local device or LAN OS/service result was confirmed, and none was added to the synthetic training set (data/LAN_ARP_DISCOVERY_20261209.md; data/LAN_WIRESHARK_DISCOVERY_20261209.md).",
        142: "The Ubuntu presentation path uses the isolated Docker profiles, existing account sign-in, saved scan 14 and the Flask assessment-method switch. The presenter shows rule evidence, then switches to the ML-only v3 result and its scope note. A fresh scan may be shown only inside the authorised isolated lab after interactive sudo validation; saved scan 14 is the fallback. No passwordless sudo is required. The route, feature-schema, mode-isolation and scope-boundary checks are recorded in lab/verify_flask_vm.py, tests/test_flask_modes.py and tests/test_exposure_inference.py. Independent profiles or scenarios and a human final-label review would be needed before any later combined-risk model evaluation.",
        145: "Table 4.13: Captured Ubuntu presentation evidence",
        147: "Figures 4.18–4.23 were rendered from the Ubuntu Flask application or the Ubuntu Docker service check on 10 December 2026. The Flask captures use the saved scan-14 database through the application test client; authenticated pages used an existing account session ID for repeatability. The rule and ML images come from separate selected views. They document rendered interface states and route checks. Live password entry is a separate presentation step. The Docker check image renders command output from docker ps and a successful HTTP request to the isolated SH-05 synthetic status fixture. These images do not establish real-device accuracy or a final combined-risk result.",
        149: "This chapter records the design and completed implementation of a locally hosted service-exposure assessment prototype. The Ubuntu Flask interface presents saved rule priorities and experimental v3 exposure in separate selectable views and exports. Its eligibility check limits v3 inference to unchanged, reviewed Docker lab profiles. The saved model classified 15 of 21 such profiles correctly in internal leave-one-profile-out evaluation, including five of eight High profiles. These figures describe policy agreement in a simulated lab only.",
        150: "The Docker networks and synthetic fixtures support service and scripted-workflow checks, while their partial coverage and unsigned combined-priority drafts limit the conclusions. The eight integrated rows remain deferred after the assistant sufficiency review. The final presentation can use saved scan 14, the tested Flask routes, CSV and the screenshots in Section 4.6; a fresh authorised lab scan is optional. Independent profile or scenario evidence and human final labels belong to a later Spiral iteration.",
    }
    for index, value in replacement.items():
        paragraphs[index].text = value

    table = doc.tables[11]
    updates = {
        1: ("Ubuntu 26.04 ARM64 VM, isolated Docker networks, Python and scikit-learn 1.9.1; Flask installed in the VM.", "Completed local presentation environment; Docker emulates services."),
        2: ("Existing bcrypt admin/viewer accounts; login page, role badge, protected routes and CSRF forms verified.", "Both roles opened scan 14; viewer scan-page access returned 403. Live credential entry remains a presentation step."),
        3: ("23 Docker service profiles and eight scenario replicas; saved Nmap scan 14 has 23 hosts.", "Fresh scanning is limited to an authorised isolated lab run with interactive sudo; saved scan 14 is the fallback."),
        4: ("Nmap observations and rule results are retained in the Ubuntu SQLite database; the deployment preserved the database checksum.", "Raw application XML is temporary; recorded review artifacts retain hashes and scan context."),
        5: ("Reviewed v3 artifact loaded in Ubuntu; 21 profiles, 15/21 correct, High recall 5/8 in leave-one-profile-out evaluation.", "Experimental result is shown only for unchanged reviewed lab signatures. This is not real-device accuracy."),
        6: ("Integrated windows linked 155 unique Zeek UIDs; SH-05 status window linked 12 numbered fixtures to 12 distinct UIDs.", "Synthetic service and role evidence remains partial; physical asset behaviour and compromise were not tested."),
        7: ("Eight combined-priority drafts and an assistant sufficiency review that deferred all eight final labels.", "Official integrated queue labels remain blank. No combined-risk model is trained or displayed."),
        9: ("Separate Flask rule and ML views, host detail, history and mode-specific CSV verified in Ubuntu for admin and viewer; captures are included below.", "Legacy risk_model.joblib predictions are not labelled v3. PDF, account settings and combined-risk interface are outside scope."),
        10: ("Seven v3 feature columns and artifact version verified; supported, excluded, changed-service and non-lab cases tested.", "Independent scenario evaluation and human final-label review remain future work."),
    }
    for row_number, (evidence, status) in updates.items():
        table.cell(row_number, 1).text = evidence
        table.cell(row_number, 2).text = status

    image_table = doc.tables[12]
    cell = image_table.cell(0, 0)
    cell.text = "Ubuntu presentation captures (10 December 2026)"
    captures = [
        ("01-login.png", "Figure 4.18: Flask login page, before authentication."),
        ("02-scan-overview.png", "Figure 4.19: Saved scan 14 rule-priority overview with the assessment-method switch."),
        ("03-host-evidence.png", "Figure 4.20: Rule view for lab host 172.28.0.40 and its observed Telnet service."),
        ("04-experimental-ml.png", "Figure 4.21: Reviewed v3 experimental exposure, model version and scope note."),
        ("05-unavailable-profile.png", "Figure 4.22: Excluded lab profile returns Unavailable for experimental ML."),
        ("06-docker-service-check.png", "Figure 4.23: Ubuntu Docker SH-05 status container and synthetic HTTP fixture check."),
    ]
    for filename, caption in captures:
        picture = cell.add_paragraph()
        picture.add_run().add_picture(str(ROOT / "presentation/screenshots" / filename), width=Inches(5.6))
        cell.add_paragraph(caption)

    screenshot_table = doc.tables[13]
    screenshot_table.cell(0, 1).text = "Captured evidence"
    screenshot_table.cell(0, 2).text = "What it verifies and its limit"
    descriptions = [
        ("Login", "Figure 4.18: rendered Flask sign-in page; live password entry is demonstrated manually."),
        ("Rule overview", "Figure 4.19: 23 saved scan-14 hosts, rule results and the method switch."),
        ("Host evidence", "Figure 4.20: observed service and saved rule explanation for a reviewed lab host."),
        ("Experimental v3 result", "Figure 4.21: model version and internal-experiment scope label."),
        ("Abstention", "Figure 4.22: excluded profile has no v3 label."),
        ("Docker service check", "Figure 4.23: running SH-05 container and synthetic status.json HTTP response."),
    ]
    for i, (name, description) in enumerate(descriptions, start=1):
        screenshot_table.cell(i, 0).text = str(i)
        screenshot_table.cell(i, 1).text = name
        screenshot_table.cell(i, 2).text = description
    for row in list(screenshot_table.rows)[7:]:
        screenshot_table._tbl.remove(row._tr)

    doc.save(SOURCE)
    print(f"Updated {SOURCE}")


if __name__ == "__main__":
    main()
