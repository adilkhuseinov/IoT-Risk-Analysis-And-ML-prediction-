#!/usr/bin/env bash
set -eu

data_dir=/media/psf/Home/Desktop/Investigation/IoT-Risk-Future-Training/data

case "${1:-}" in
  boundary)
    file="$data_dir/scenario_boundary_validation_20261209.json"
    printf '$ bash presentation/capture_lab_terminal_output.sh boundary\n'
    jq -r '
      "scope: \(.scope)",
      "total TCP paths checked: \(.total_checks)",
      "checks passed: \(.passed_checks)",
      "permitted paths: \([.checks[] | select(.expected_reachable)] | length)",
      "denied paths: \([.checks[] | select(.expected_reachable | not)] | length)"
    ' "$file"
    ;;
  integrated)
    file="$data_dir/scenario_integrated_evidence_audit_20261209.json"
    printf '$ bash presentation/capture_lab_terminal_output.sh integrated\n'
    jq -r '
      "scope: \(.scope)",
      "review queue rows: \(.queue_rows)",
      "role-to-flow links: \(.row_to_flow_links)",
      "unique linked outer Zeek flows: \(.unique_linked_flow_uid_capture_pairs)",
      (.captures | to_entries[] |
        "\(.key): interfaces=\(.value.target_interface_count), open_ports=\(.value.nmap_open_port_count), service_operations=\(.value.service_operations), linked_operations=\(.value.linked_operations), packet_drops=\([.value.packet_drops[]] | add)")
    ' "$file"
    ;;
  sh05)
    file="$data_dir/scenario_sh05_status_20261210b_validation.json"
    printf '$ bash presentation/capture_lab_terminal_output.sh sh05\n'
    jq -r '
      "capture: \(.capture_id)",
      "numbered HTTP fixtures: \(.normal_operations | length)",
      "responses matching fixtures: \([.normal_operations[] | select(.response_matched_fixture)] | length)",
      "unique linked Zeek flows: \(.unique_normal_flow_count)",
      "packet drops: \(.packet_drops)",
      "final combined label: \(.final_combined_label)"
    ' "$file"
    ;;
  *)
    printf 'Usage: %s {boundary|integrated|sh05}\n' "$0" >&2
    exit 2
    ;;
esac
