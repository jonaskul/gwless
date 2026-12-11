#!/bin/bash
# Reset the Gwless dashboard login and restart the service.
# Run inside the container, or from the Proxmox host:
#   pct exec <CTID> -- bash /opt/gwless/reset-password.sh
#   pct exec <CTID> -- bash /opt/gwless/reset-password.sh --password 'new-password'
set -euo pipefail
cd /opt/gwless
python3 -m backend.reset_password "$@"
case "${1:-}" in --if-unset|-h|--help) ;; *)
    systemctl restart gwless
    echo "Service restarted." ;;
esac
