#!/usr/bin/env bash
# Run after building the owners and the opt-in joint profile. Only the existing
# PandaAuth test boundary accepts an endpoint. Product stores are fixture-owned.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/../../../.." && pwd)
workspace=$(dirname "$root")
: "${TMPDIR:?absolute private task temp required}" "${JOINT_PG_BIN:?PostgreSQL 19 bin required}"
: "${PANDA_AUTH_TEST_POSTGRES:?isolated Auth test boundary required}" "${PANDA_ACCOUNT_TEST_CHROMIUM:?}"
[[ $TMPDIR = /* && $JOINT_PG_BIN = /* ]]
job=$(mktemp -d "$TMPDIR/joint.XXXXXXXX")
pid=
caddy_pid=
cleanup() {
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    if [[ -n $caddy_pid ]]; then kill "$caddy_pid" 2>/dev/null || true; wait "$caddy_pid" || true; fi
    if [[ -e "$job/db/postmaster.pid" ]]; then
        "$JOINT_PG_BIN/pg_ctl" -D "$job/db" -m fast -w stop || return 1
    fi
    rm -rf -- "$job"
}
trap cleanup EXIT
auth_socket=
if [[ -n ${PANDALABS_TEST_RUN:-} && ${PGHOST:-} == "$TMPDIR" ]]; then auth_socket=$PGHOST; fi
unset PGHOST PGPORT PGDATABASE PGUSER PGPASSWORD PGSERVICE PGSERVICEFILE PGOPTIONS
"$JOINT_PG_BIN/initdb" -D "$job/db" --no-locale -E UTF8 -A trust >/dev/null
"$JOINT_PG_BIN/pg_ctl" -D "$job/db" -l "$job/pg.log" -o "-k $job -h '' -c jit=off" -w start
psql=("$JOINT_PG_BIN/psql" -X -q -h "$job" -v ON_ERROR_STOP=1)
"${psql[@]}" -d postgres <<'SQL'
CREATE ROLE panda_account_runtime LOGIN;
CREATE ROLE panda_account_admin_runtime LOGIN;
CREATE DATABASE panda_account;
SQL
account=$workspace/panda-account-server
for sql in "$account"/db/00{1,2,3,4}-*.sql; do
    "${psql[@]}" -d panda_account -f "$sql" >/dev/null
done
export PANDA_ACCOUNT_TEST_NODE=$(command -v node) PANDA_ACCOUNT_WEB_ROOT=$workspace/panda-account-web
export PANDA_ACCOUNT_ADMIN_ROOT=$job/admin
mkdir -p "$job/admin/wwwroot/admin"
cp -R "$workspace/panda-account-admin/frontend/dist" "$job/admin/wwwroot/admin/ui"
export ACCOUNT_TEST_OPERATIONS_TOKEN=$(openssl rand -hex 32) JOINT_DIRECTORY=$(openssl rand -hex 32)
export JOINT_TARGET=$(openssl rand -hex 32) JOINT_PRODUCT=$(openssl rand -hex 32) JOINT_ADMIN=$(openssl rand -hex 32)
source "$root/tests/PandaAuth.Tests/Fixtures/PandaAccount/private-channels.sh"
(
    cd "$account"
    export ConnectionStrings__Account="Host=$job;Database=panda_account;Username=panda_account_runtime"
    export ConnectionStrings__Operations="Host=$job;Database=panda_account;Username=panda_account_admin_runtime"
    export Catalogue__ServiceToken=$(openssl rand -hex 32) Operations__ServiceToken=$ACCOUNT_TEST_OPERATIONS_TOKEN
    export Operations__Operators__ffe34276d82143239ca92c6a581e8007=read,edit,publish,provision
    export Provisioning__AdminToken=$JOINT_ADMIN Provisioning__OasisToken=$JOINT_PRODUCT
    export Provisioning__DirectoryToken=$JOINT_DIRECTORY Provisioning__DirectoryOrigin=https://localhost:$account_directory
    export Provisioning__DirectoryClientPem=$job/account-directory.pem Provisioning__DirectoryServerCa=$job/account-directory-server-ca.crt
    export Provisioning__OasisOrigin=https://localhost:$account_sales
    export Provisioning__OasisClientPem=$job/account-sales.pem Provisioning__OasisServerCa=$job/account-sales-server-ca.crt
    exec dotnet bin/Debug/net10.0/PandaAccount.Server.dll --urls http://127.0.0.1:0
) >"$job/account.log" 2>&1 &
pid=$!
for i in {1..150}; do grep -q 'Now listening on:' "$job/account.log" && break; sleep .2; done
export ACCOUNT_TEST_URL=$(awk '/Now listening on:/{print $NF;exit}' "$job/account.log")
[[ "$ACCOUNT_TEST_URL" = http://127.0.0.1:* ]]
cd "$root"
# The managed Auth fixture validates its own socket against the run manifest.
if [[ -n $auth_socket ]]; then export PGHOST=$auth_socket; fi
dotnet test tests/PandaAuth.Tests --no-build -p:PandaAccountBrowserJoint=true -p:OrganizationJoint=true \
    --filter FullyQualifiedName~Platform_opens_organizations_with_shared_administrator
receipts=$("${psql[@]}" -d panda_account -At <<'SQL'
SELECT string_agg(operation, ',' ORDER BY id)
FROM account_operations.audit
WHERE app_id = 'oasis-sales-workbench'
  AND actor IN (SELECT actor FROM account_provisioning.operations WHERE state = 'opened');
SELECT count(*), count(DISTINCT organization_id), count(DISTINCT tenant_id),
       count(DISTINCT actor), count(*) FILTER (WHERE actor = administrator)
FROM account_provisioning.operations
JOIN account_provisioning.products USING (organization_id, product_id)
WHERE state = 'opened' AND app_id = 'oasis-sales-workbench';
SQL
)
[[ "$receipts" == $'app.draft,app.publish\n3|3|3|1|2' ]]
