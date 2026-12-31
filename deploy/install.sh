#!/bin/bash
# Installs or updates OfficeAdminStarter on Debian. Run as root, inside the container.
#   First time : bash install.sh SERVER_IP ALLOWED_NETWORKS     e.g. 192.168.0.50 192.168.0.0/24,10.8.0.0/24
#   Update     : bash install.sh                                 keeps settings and data
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name=officeadminstarter
conf=/etc/$name/config.toml
fail() { echo "STOP: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run this as root"
[ "$(uname -m)" = x86_64 ] || fail "this program is built for 64-bit Intel/AMD (x86_64)"
[ -f "$here/$name-server" ] || fail "$name-server is not next to this script"

if [ ! -f "$conf" ]; then
    ip=${1:-}; networks=${2:-}
    [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fail "give the server IP first, for example 192.168.0.50"
    [[ $networks =~ ^[0-9./]+(,[0-9./]+)*$ ]] || fail "give the allowed networks second, for example 192.168.0.0/24"
fi

id -u $name >/dev/null 2>&1 || useradd --system --home-dir /var/lib/$name --no-create-home --shell /usr/sbin/nologin $name
install -d -m 755 /opt/$name
install -d -m 750 -o root -g $name /etc/$name
if [ ! -f "$conf" ]; then
    cat > "$conf.new" <<EOF
# Restart after a change: systemctl restart $name
# public_ip goes into the certificate and into every client zip.
public_ip = "$ip"
port = 8443
data_dir = "/var/lib/$name"
# Office LAN, and the VPN network if you use one.
allowed_networks = ["${networks//,/\", \"}"]
# Bangladesh is UTC+6
utc_offset_minutes = 360

# Remove the "#" to change a limit.
[thresholds]
# disk_warning_percent = 15.0
# disk_critical_percent = 5.0
# disk_critical_gb = 5.0
# threat_recent_days = 30
# stale_report_days = 10
# keep_reports_days = 180
EOF
    chown root:$name "$conf.new"; chmod 640 "$conf.new"; mv "$conf.new" "$conf"
fi

old=/opt/$name/$name-server
[ -f "$old" ] && cp -p "$old" "$old.previous"
install -m 755 "$here/$name-server" "$old.new"
mv "$old.new" "$old"
install -m 644 "$here/$name.service" /etc/systemd/system/$name.service
systemctl daemon-reload
systemctl enable --quiet $name
started=$(date '+%Y-%m-%d %H:%M:%S')
systemctl restart $name

# "Started" is not proof. Wait until the program says it is ready and keeps running.
for _ in $(seq 1 30); do
    sleep 1
    log=$(journalctl -u $name --since "$started" -o cat --no-pager 2>/dev/null || true)
    if systemctl is-active --quiet $name && grep -q '^Certificate SHA-256:' <<<"$log" \
        && (exec 3<>/dev/tcp/127.0.0.1/8443) 2>/dev/null; then
        echo
        echo "OK: the server is running."
        grep -E '^(Address|SETUP CODE):' <<<"$log" || true
        exit 0
    fi
done
echo "$log" | tail -n 20
fail "the server did not start. The lines above say why."
