# Isolated identity view preview

Test-only host for actual compiled Server Razor views and existing static assets. Product startup, authentication, database, SMTP, configuration/env loading and production actions are not executed. A fixed synthetic model selects each view; production route metadata remains available only for correct form action generation. A request boundary prevents all production endpoints from executing. Never submit these forms as an authentication test.

`dotnet run --project tests/IdentityViewHost/PandaAuth.Server.IdentityViewHost.csproj -- <absolute-Server-root> <fresh-private-metadata-path>` starts random HTTPS loopback with an ephemeral certificate and DP. Stop with Ctrl-C. The Auth coordinator owns the optional Playwright browser driver `scripts/tests/server-identity-browser.py`; rendering/browser results prove presentation only, not credential/MFA/tenant authorization or human acceptance.

## Managed Linux smoke

From the Server checkout, set META to the local Meta checkout and use the development task's private temporary root. Run with the sibling Share checkout available.

```bash
pandalabs-dev run --repo panda-auth-server --storage native -- \
  "$META/scripts/pandalabs-test" run --repo panda-auth-server --task auth-http -- \
  bash -ec 'cd "$1"
    export DOTNET_EnableDiagnostics=0 UseSharedCompilation=false MSBUILDDISABLENODEREUSE=1
    dotnet build tests/IdentityViewHost --source "$NUGET_PACKAGES"
    python3 -IB tests/IdentityViewHost/managed-smoke.py' _ "$PWD"
```

The smoke uses the local package cache, requests the synthetic login page over the preview's self-signed HTTPS listener, waits for the child to exit and checks that the port refuses connections. The managed runner owns the temporary metadata and retains its cleanup report.
