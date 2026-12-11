# Isolated Docker service lab

The working app's default scan target is the authorized `iot-lab` network (`172.28.0.0/24`). `profiles.csv` describes 23 simulated service profiles. These containers emulate observed network services; they are not physical IoT devices.

On a host with Docker access, `sh lab/create-profiles.sh` creates the original service profiles and `sh lab/create-secure-profiles.sh` adds three protected MQTT profiles. The scripts skip container names that already exist. The scanner's observed ports, rather than the profile descriptions, determine rule results and eligible v3 ML inference.

`lab/verify_profiles.py` and `lab/verify_secure_profiles.py` check the saved Nmap evidence in `lab-scans/`. `lab/record_lab_scan.py` can record a new authorized lab scan for review. It does not create a new independent training example from a repeated profile.

For the Ubuntu Flask demo, see [presentation/DEMO.md](../presentation/DEMO.md). `lab/deploy_flask_vm.sh`, `lab/run_vm_tests.sh`, and `lab/verify_flask_vm.py` support deployment and verification while retaining the VM's own database and model files. The full lab experiment notes and capture scripts are in the sibling [training folder](../../IoT-Risk-Future-Training/lab/README.md).
