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
exec "$DOTNET_ROOT/dotnet" test tests/PandaAuth.Tests/PandaAuth.Tests.csproj --no-restore -m:1 \
    --filter 'FullyQualifiedName~PostgresTestBoundaryTests|FullyQualifiedName~UnifiedAccountAdmissionTests|FullyQualifiedName~HostedAdminActionTests|FullyQualifiedName~ApplicationGrantTests'
