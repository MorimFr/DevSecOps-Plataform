#!/bin/sh
# Frontend entrypoint: renders the Host allowlist from DSP_PUBLIC_PORT into tmpfs, then runs nginx.
# The official image's /docker-entrypoint.sh is not used (it writes into /etc/nginx).
set -eu

port="${DSP_PUBLIC_PORT:-3000}"
case "$port" in
    ''|*[!0-9]*) echo "DSP_PUBLIC_PORT must be numeric" >&2; exit 64 ;;
esac
if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    echo "DSP_PUBLIC_PORT out of range" >&2
    exit 64
fi

umask 077
for dir in client_body proxy fastcgi uwsgi scgi; do
    mkdir -p "/tmp/nginx/$dir"
done

cat > /tmp/nginx/allowed_hosts.conf <<EOF
map \$http_host \$dsp_host_ok {
    default 0;
    "127.0.0.1:${port}" 1;
    "localhost:${port}" 1;
}
EOF

exec nginx -c /etc/nginx/nginx.conf -g 'daemon off;'
