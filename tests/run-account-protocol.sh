#!/usr/bin/env bash
# Run inside Meta pandalabs-test --postgres isolated from the repository root.
set -euo pipefail
[[ ${PANDALABS_TEST_RUN:-} =~ ^run-[a-f0-9]{16}$ ]]
[[ "$PGHOST" == "$TMPDIR" && "$PGHOST" == */"$PANDALABS_TEST_RUN"/resources ]]
[[ "$PGUSER" == fixture && "$PGDATABASE" == postgres && "$PGPORT" == 5432 ]]
[[ -S "$PGHOST/.s.PGSQL.5432" && "$(<"$PGHOST/.owner")" == "$PANDALABS_TEST_RUN" ]]
[[ "$DOTNET_ROOT" == /* && -x "$DOTNET_ROOT/dotnet" ]]
export PATH="$DOTNET_ROOT:$PATH"
# Avoid diagnostic pipes outliving the managed resource tree.
export DOTNET_EnableDiagnostics=0 DOTNET_CLI_USE_MSBUILD_SERVER=0
export PANDA_AUTH_TEST_POSTGRES="Host=$PGHOST;Port=$PGPORT;Database=$PGDATABASE;Username=$PGUSER"
# Restore the solution with -p:BambooInternetJoint=true before this isolated lane.
if [[ $# == 1 && ( $1 == bamboo || $1 == bamboo-entry ) ]]; then
    export BambooInternetJoint=true
    if [[ $1 == bamboo-entry ]]; then
        export PandaAccountBrowserJoint=true
        [[ "$PANDA_ACCOUNT_TEST_NODE" == /* && -x "$PANDA_ACCOUNT_TEST_NODE" ]]
        [[ "$PANDA_ACCOUNT_TEST_CHROMIUM" == /* && -x "$PANDA_ACCOUNT_TEST_CHROMIUM" && ( -x /usr/bin/caddy || -x /usr/local/bin/caddy ) ]]
        PANDA_ACCOUNT_PAIR_ROOT="$(cd ../panda-account && pwd -P)"
        PANDA_BAMBOO_INTERNET_DIST="$(cd ../panda-bamboo-webapp/frontend/dist && pwd -P)"
        PANDA_ACCOUNT_TEST_LOGO="$(cd ../panda-account-web/frontend/public && pwd -P)/pandaaccount-logo-horizontal.png"
        export PANDA_ACCOUNT_PAIR_ROOT PANDA_BAMBOO_INTERNET_DIST PANDA_ACCOUNT_TEST_LOGO
        [[ -f "$PANDA_ACCOUNT_PAIR_ROOT/deploy/aliyun-account-entry.caddy" && -f "$PANDA_BAMBOO_INTERNET_DIST/index.html" && -f "$PANDA_ACCOUNT_TEST_LOGO" ]]
    fi
    python3 -IB scripts/verify_server.py build --no-restore
    # Do not inherit connection overrides when creating the disposable product database.
    env -i PATH=/usr/bin:/bin PGHOST="$PGHOST" PGPORT="$PGPORT" PGUSER="$PGUSER" PGDATABASE="$PGDATABASE" \
        psql -Xqw -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE bamboo_goal_runtime LOGIN;
CREATE ROLE bamboo_goal_migration LOGIN;
CREATE DATABASE bamboo_goal_internet OWNER bamboo_goal_migration;
SQL
    export BAMBOO_INTERNET_TEST_POSTGRES="Host=$PGHOST;Port=$PGPORT;Database=bamboo_goal_internet;Username=bamboo_goal_runtime"
    ConnectionStrings__KnowledgeMigration="Host=$PGHOST;Port=$PGPORT;Database=bamboo_goal_internet;Username=bamboo_goal_migration" \
        dotnet ../panda-bamboo-server/src/Knowledge.Pilot/bin/Debug/net10.0/Knowledge.Pilot.dll \
        --migrate-internet-workspaces --runtime-role bamboo_goal_runtime
    if [[ $1 == bamboo-entry ]]; then
        name=PandaAccountBrowserJointTests.BambooEntryUsesPairedAccountSite
        joint=(tests/PandaAuth.Tests/PandaAuth.Tests.csproj --no-build -m:1 -p:PandaAccountBrowserJoint=true -p:BambooInternetJoint=true)
        discovered=$("$DOTNET_ROOT/dotnet" test "${joint[@]}" --list-tests)
        grep -Fq "$name" <<< "$discovered"
        # Restore ../panda-account-server with --locked-mode before this lane.
        exec python3 -IB tests/PandaAuth.Tests/Fixtures/PandaAccount/entry-account.py
    fi
    exec python3 -IB scripts/verify_server.py test --filter 'FullyQualifiedName~BambooInternetJointTests|FullyQualifiedName~BambooSharesVerifiedSubject'
fi
# Build with PandaAccountBrowserJoint=true and provide the standalone Web root and
# the Auth Server hosted-security directory from the verified candidate images.
if [[ $# == 1 && $1 == security-browser ]]; then
    [[ "$PANDA_ACCOUNT_TEST_NODE" == /* && -x "$PANDA_ACCOUNT_TEST_NODE" ]]
    [[ "$PANDA_ACCOUNT_TEST_CHROMIUM" == /* && -x "$PANDA_ACCOUNT_TEST_CHROMIUM" ]]
    [[ -f "$PANDA_ACCOUNT_WEB_ROOT/src/PandaAuth.Me/wwwroot/me/index.html" ]]
    [[ -f "$PANDA_AUTH_HOSTED_SECURITY_BUNDLE/hosted-security.html" ]]
    joint=(tests/PandaAuth.Tests/PandaAuth.Tests.csproj --no-build -m:1 -p:PandaAccountBrowserJoint=true)
    test_name=PandaAccountBrowserJointTests.AccountSecurityUsesSameOriginLoginAndServerBundle
    discovered=$("$DOTNET_ROOT/dotnet" test "${joint[@]}" --list-tests)
    grep -Fq "$test_name" <<< "$discovered"
    public_name=PandaAccountBrowserJointTests.AccountSecurityUsesNewPublicRegistration
    grep -Fq "$public_name" <<< "$discovered"
    exec "$DOTNET_ROOT/dotnet" test "${joint[@]}" --filter "FullyQualifiedName~$test_name|FullyQualifiedName~$public_name"
fi
# For identity-browser build with -p:PandaAccountBrowserJoint=true first,
# build the sibling standalone Me and Admin frontends and supply absolute Node and Chromium paths.
if [[ $# == 1 && ( $1 == identity-browser || $1 == oasis-browser ) ]]; then
    [[ "$PANDA_ACCOUNT_TEST_NODE" == /* && -x "$PANDA_ACCOUNT_TEST_NODE" ]]
    [[ "$PANDA_ACCOUNT_TEST_CHROMIUM" == /* && -x "$PANDA_ACCOUNT_TEST_CHROMIUM" ]]
    PANDA_ACCOUNT_WEB_ROOT="$(cd ../panda-account-web && pwd -P)"
    export PANDA_ACCOUNT_WEB_ROOT
    [[ -f "$PANDA_ACCOUNT_WEB_ROOT/src/PandaAuth.Me/wwwroot/me/index.html" ]]
    # Release compiler memory before starting the browser and three test hosts.
    joint=(tests/PandaAuth.Tests/PandaAuth.Tests.csproj --no-build -m:1 -p:PandaAccountBrowserJoint=true)
    if [[ $1 == oasis-browser ]]; then
        # Build with both PandaAccountBrowserJoint and OrganizationJoint enabled.
        PANDA_OASIS_SALES_DIST="$(cd ../panda-oasis-sales-workbench/frontend/dist && pwd -P)"
        export PANDA_OASIS_SALES_DIST
        [[ -f "$PANDA_OASIS_SALES_DIST/index.html" ]]
        joint+=(-p:OrganizationJoint=true)
        discovered=$("$DOTNET_ROOT/dotnet" test "${joint[@]}" --list-tests)
        grep -Fq 'PandaAccountBrowserJointTests.SharedOasisAndAccountRevokeTheSameBrowserSession' <<< "$discovered"
        exec "$DOTNET_ROOT/dotnet" test "${joint[@]}" --filter 'FullyQualifiedName~SharedOasisAndAccountRevokeTheSameBrowserSession'
    fi
    dist=../panda-account-admin/frontend/dist
    [[ -f "$dist/index.html" ]]
    PANDA_ACCOUNT_ADMIN_ROOT=$(mktemp -d "$TMPDIR/account-admin.XXXXXXXX")
    export PANDA_ACCOUNT_ADMIN_ROOT
    mkdir -p "$PANDA_ACCOUNT_ADMIN_ROOT/wwwroot/admin/ui"
    cp -R "$dist/." "$PANDA_ACCOUNT_ADMIN_ROOT/wwwroot/admin/ui/"
    discovered=$("$DOTNET_ROOT/dotnet" test "${joint[@]}" --list-tests)
    for name in LegacyOperatorMigratesOnlyApprovedGrantThroughAccount PersonalLoginReusesSessionForIdentityAdminAndLogsOutBoth IdentityOnlyOperatorGrantsPandaMadeAdmissionThroughAccount IdentityOnlyOperatorGrantsCloudAccessThroughAccount IdentityOnlyOperatorGrantsBusinessAccessThroughAccount IdentityRoleChangeUsesTheIssuerAndSurvivesBrowserReturn; do
        grep -Fq "PandaAccountBrowserJointTests.$name" <<< "$discovered" || {
            echo "Missing $name. Build the joint test project before running." >&2
            exit 1
        }
    done
    exec "$DOTNET_ROOT/dotnet" test "${joint[@]}" \
        --filter 'FullyQualifiedName~LegacyOperatorMigratesOnlyApprovedGrantThroughAccount|FullyQualifiedName~PersonalLoginReusesSessionForIdentityAdminAndLogsOutBoth|FullyQualifiedName~IdentityOnlyOperatorGrantsPandaMadeAdmissionThroughAccount|FullyQualifiedName~IdentityOnlyOperatorGrantsCloudAccessThroughAccount|FullyQualifiedName~IdentityOnlyOperatorGrantsBusinessAccessThroughAccount|FullyQualifiedName~IdentityRoleChangeUsesTheIssuerAndSurvivesBrowserReturn|FullyQualifiedName~LoginMfaChallengeTests|FullyQualifiedName~MfaOperationGrantTests|FullyQualifiedName~HostedAdminActionTests'
fi
[[ $# == 0 ]]
exec "$DOTNET_ROOT/dotnet" test tests/PandaAuth.Tests/PandaAuth.Tests.csproj --no-restore -m:1 \
    --filter 'FullyQualifiedName~PostgresTestBoundaryTests|FullyQualifiedName~UnifiedAccountAdmissionTests|FullyQualifiedName~HostedAdminActionTests|FullyQualifiedName~ApplicationGrantAuditTests|FullyQualifiedName~ApplicationGrantTests'
