#!/bin/sh
# Frontend entrypoint: renders the per-start nginx includes into tmpfs, then runs nginx.
# The official image's /docker-entrypoint.sh is not used (it writes into /etc/nginx).
#
#   /tmp/nginx/vhosts.conf          Host (with port) -> virtual host, from DSP_PUBLIC_PORT
#                                   (ST-WEB-01): platform = 127.0.0.1 / localhost,
#                                   sonar = sonar.localhost (ADR-028 option C)
#   /tmp/nginx/listen.conf          listen only on the `public` network address (T-25, ST-NET-11)
#   /tmp/nginx/listen-default.conf  the same, for the catch-all server that refuses other Hosts
#   /tmp/nginx/sonar-redirect.conf  platform /sonarqube/ -> the SonarQube origin
#
# Any doubt about the listen address stops the container (fail closed).
set -eu

port="${DSP_PUBLIC_PORT:-3000}"
case "$port" in
    ''|*[!0-9]*) echo "DSP_PUBLIC_PORT must be numeric" >&2; exit 64 ;;
esac
if [ "${#port}" -gt 5 ] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    echo "DSP_PUBLIC_PORT out of range" >&2
    exit 64
fi

# The `public` network is the frontend's only non-internal network, so it is the only one with
# a default route (Docker sets no gateway on `internal: true` networks). Its address is the one
# Docker forwards the published port to.
routes="$(ip -4 route show default)"
if [ "$(printf '%s\n' "$routes" | grep -c '^default ')" -ne 1 ]; then
    echo "expected exactly one default route (the public network)" >&2
    exit 65
fi
iface="$(printf '%s\n' "$routes" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')"
addrs="$(ip -4 -o addr show dev "$iface" scope global | awk '{print $4}' | cut -d/ -f1)"
if [ "$(printf '%s\n' "$addrs" | grep -c .)" -ne 1 ]; then
    echo "expected exactly one IPv4 address on the public interface" >&2
    exit 65
fi
case "$addrs" in
    *[!0-9.]*|'') echo "invalid public address" >&2; exit 65 ;;
esac

umask 077
for dir in client_body proxy fastcgi uwsgi scgi; do
    mkdir -p "/tmp/nginx/$dir"
done

cat > /tmp/nginx/vhosts.conf <<EOF
map \$http_host \$dsp_vhost {
    default "";
    "127.0.0.1:${port}" platform;
    "localhost:${port}" platform;
    "sonar.localhost:${port}" sonar;
}
EOF

printf 'listen %s:8080;\n' "$addrs" > /tmp/nginx/listen.conf
printf 'listen %s:8080 default_server;\n' "$addrs" > /tmp/nginx/listen-default.conf
printf 'return 302 http://sonar.localhost:%s/sonarqube/;\n' "$port" > /tmp/nginx/sonar-redirect.conf

echo "listening on ${addrs}:8080 (public network); origins 127.0.0.1:${port} and sonar.localhost:${port}" >&2
exec nginx -c /etc/nginx/nginx.conf -g 'daemon off;'
