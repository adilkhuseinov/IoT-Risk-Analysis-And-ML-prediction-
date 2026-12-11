#!/usr/bin/env bash
set -euo pipefail
cd /home/parallels/Desktop/IoT-Risk
PYTHONPATH=. .venv/bin/python -m pytest -q
