#!/bin/bash
# Runs on the Proxmox host, as root, from the unpacked release folder.
#   bash proxmox.sh install SERVER_IP/BITS GATEWAY [ALLOWED_NETWORKS]
#       e.g. bash proxmox.sh install 192.168.0.50/24 192.168.0.1 192.168.0.0/24,10.8.0.0/24
#   bash proxmox.sh update        replaces the program, keeps settings and data
#   bash proxmox.sh setup-code    forget the password and show a new setup code
# Optional: CTID=120 STORAGE=local-lvm TEMPLATE_STORAGE=local BRIDGE=vmbr0 VLAN=20 bash proxmox.sh install ...
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name=officeadminstarter
fail() { echo "STOP: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "run this as root"
command -v pct >/dev/null || fail "this is not a Proxmox host"

find_ct() {
    local ids
    ids=$(pct list | awk -v n=$name 'NR > 1 && $NF == n { print $1 }')
    [ -n "$ids" ] || fail "no container named $name was found"
    [ "$(wc -l <<<"$ids")" = 1 ] || fail "more than one container is named $name. Remove the wrong one first."
    echo "$ids"
}

push() {
    pct exec "$1" -- mkdir -p /root/release
    for f in $name-server $name.service install.sh; do pct push "$1" "$here/$f" "/root/release/$f"; done
}

case "${1:-}" in
install)
    cidr=${2:-}; gateway=${3:-}
    [[ $cidr =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3})/([0-9]{1,2})$ ]] || fail "give the address like 192.168.0.50/24"
    ip=${BASH_REMATCH[1]}
    [[ $gateway =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fail "give the router address, like 192.168.0.1"
    networks=${4:-$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$cidr")}
    [ -f "$here/$name-server" ] || fail "$name-server is not next to this script"
    pct list | awk 'NR > 1 { print $NF }' | grep -qx $name && fail "it is already installed. Use: bash proxmox.sh update"
    ping -c 1 -W 1 "$ip" >/dev/null 2>&1 && fail "$ip is already used by another device. Choose a free address."

    ctid=${CTID:-$(pvesh get /cluster/nextid)}
    storage=${STORAGE:-$(pvesm status -content rootdir | awk 'NR > 1 && $3 == "active" { print $1; exit }')}
    tstorage=${TEMPLATE_STORAGE:-$(pvesm status -content vztmpl | awk 'NR > 1 && $3 == "active" { print $1; exit }')}
    [ -n "$storage" ] && [ -n "$tstorage" ] || fail "no storage found. Set STORAGE and TEMPLATE_STORAGE."
    pveam update >/dev/null || echo "The template list could not be updated. Trying with the old one."
    template=$(pveam available -section system | awk '$2 ~ /^debian-1[23]-standard/ { print $2 }' | sort -V | tail -n 1)
    [ -n "$template" ] || fail "no Debian template was found"
    pveam list "$tstorage" | grep -q "$template" || pveam download "$tstorage" "$template"

    echo "Container $ctid, address $cidr, router $gateway, allowed networks $networks"
    pct create "$ctid" "$tstorage:vztmpl/$template" --hostname $name --unprivileged 1 --features nesting=1 \
        --cores 2 --memory 1024 --swap 512 --rootfs "$storage:10" --onboot 1 \
        --net0 "name=eth0,bridge=${BRIDGE:-vmbr0},ip=$cidr,gw=$gateway${VLAN:+,tag=$VLAN}"
    pct start "$ctid"
    for _ in $(seq 1 30); do
        state=$(pct exec "$ctid" -- systemctl is-system-running 2>/dev/null || true)
        case $state in running|degraded) break ;; esac
        sleep 1
    done
    push "$ctid"
    pct exec "$ctid" -- bash /root/release/install.sh "$ip" "$networks"
    ;;
update)
    [ -f "$here/$name-server" ] || fail "$name-server is not next to this script"
    ctid=$(find_ct)
    push "$ctid"
    pct exec "$ctid" -- bash /root/release/install.sh
    ;;
setup-code)
    ctid=$(find_ct)
    pct exec "$ctid" -- systemctl stop $name
    pct exec "$ctid" -- runuser -u $name -- /opt/$name/$name-server /etc/$name/config.toml reset-password
    pct exec "$ctid" -- systemctl start $name
    sleep 3
    pct exec "$ctid" -- journalctl -u $name -o cat --no-pager -n 20 | grep '^SETUP CODE:' | tail -n 1
    ;;
*)
    sed -n '2,8p' "$0"
    exit 2
    ;;
esac
