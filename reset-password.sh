#!/bin/bash
# Reset the Gwless dashboard login and restart the service.
# Run inside the container, or from the Proxmox host:
#   pct exec <CTID> -- bash /opt/gwless/reset-password.sh
#   pct exec <CTID> -- bash /opt/gwless/reset-password.sh --password 'new-password'
# Installed by Ansible, the same script is /opt/gwless/current/reset-password.sh.
set -euo pipefail
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"

python=python3
run=()
# Installed by Ansible: its own Python, the data folder from the service's
# environment, and run as the service's user so the files stay its own.
if [[ -f /etc/gwless/env ]]; then
    # Only the names this needs, taken as plain text: the file is not run as
    # a shell script, so a secret with $, ` or spaces in it stays as it is.
    while IFS= read -r line || [[ -n "$line" ]]; do
        case "$line" in
            GWLESS_DATA_DIR=*|GWLESS_MANAGED=*|GWLESS_PASSWORD=*) export "$line" ;;
        esac
    done < /etc/gwless/env
    [[ -x .venv/bin/python ]] && python=.venv/bin/python
    id gwless &>/dev/null && run=(runuser -u gwless --preserve-environment --)
fi
"${run[@]}" "$python" -m backend.reset_password "$@"
case "${1:-}" in --if-unset|-h|--help) ;; *)
    systemctl restart gwless
    echo "Service restarted." ;;
esac
