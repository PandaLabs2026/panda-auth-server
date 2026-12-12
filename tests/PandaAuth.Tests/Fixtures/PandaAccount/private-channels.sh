# Sourced by run-organizations.sh in its owner-only disposable directory.
# Three separate listeners each trust only one of the three test callers.
read -r JOINT_PORT account_directory account_sales oasis_directory < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(4)]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
print(*(sock.getsockname()[1] for sock in sockets))
PY
)
export JOINT_PORT
fragment=$workspace/meta/docs/operations/artifacts/organization-pilot-private.caddy
test -f "$fragment"
cat >"$job/Caddyfile" <<CONFIG
{
    admin off
    auto_https disable_redirects
}
import "$fragment"
CONFIG

channel() {
    local caller=$1 port=$2 snippet=$3
    local prefix=$job/$caller
    for role in client server; do
        local issuer=$prefix-$role-ca
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
            -subj "/CN=$caller-$role-ca" -addext basicConstraints=critical,CA:TRUE \
            -keyout "$issuer.key" -out "$issuer.crt" 2>>"$job/tls.log"
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
            -subj "/CN=$caller-$role" -keyout "$prefix-$role.key" -out "$prefix-$role.csr" 2>>"$job/tls.log"
        printf 'extendedKeyUsage=%sAuth\nsubjectAltName=DNS:localhost\n' "$role" >"$job/ext"
        openssl x509 -req -days 1 -in "$prefix-$role.csr" -CA "$issuer.crt" -CAkey "$issuer.key" \
            -CAcreateserial -extfile "$job/ext" -out "$prefix-$role.crt" 2>>"$job/tls.log"
    done
    cat "$prefix-client.crt" "$prefix-client.key" >"$prefix.pem"
    cat >>"$job/Caddyfile" <<CONFIG
https://localhost:$port {
    bind 127.0.0.1
    import pilot-$snippet "$prefix-server.crt" "$prefix-server.key" "$prefix-client-ca.crt" 127.0.0.1:$JOINT_PORT
}
CONFIG
}
channel account-directory "$account_directory" directory
channel account-sales "$account_sales" sales-opening
channel oasis-directory "$oasis_directory" directory
export JOINT_RESOLVE=https://localhost:$oasis_directory
export JOINT_CLIENT_PEM=$job/oasis-directory.pem JOINT_SERVER_CA=$job/oasis-directory-server-ca.crt
XDG_CONFIG_HOME=$job XDG_DATA_HOME=$job caddy run --config "$job/Caddyfile" --adapter caddyfile >"$job/caddy.log" 2>&1 &
caddy_pid=$!
for i in {1..100}; do
    kill -0 "$caddy_pid" || exit 1
    if grep -q 'serving initial configuration' "$job/caddy.log"; then break; fi
    sleep .1
done
grep -q 'serving initial configuration' "$job/caddy.log"
