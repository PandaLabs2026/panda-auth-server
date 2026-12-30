"""Run the paired browser test with a real, disposable Account entitlement service."""
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[4]
ACCOUNT = ROOT.parent / "panda-account-server"
PSQL = ("psql", "-XwqAt", "-v", "ON_ERROR_STOP=1")


def cluster():
    env = os.environ
    directory = Path(env["PANDALABS_TEMP_ROOT"]) / env["PANDALABS_TEST_RUN"]
    socket = directory / "resources"
    if (not re.fullmatch(r"run-[a-f0-9]{16}", env["PANDALABS_TEST_RUN"])
            or socket.resolve(strict=True) != socket or str(socket) != env["PGHOST"]
            or str(socket) != env["TMPDIR"] or env["PGUSER"] != "fixture"
            or env["PGDATABASE"] != "postgres" or env["PGPORT"] != "5432"
            or (socket / ".owner").read_text().strip() != directory.name
            or any(env.get(k) for k in ("PGHOSTADDR", "PGSERVICE", "PGOPTIONS", "PGPASSWORD"))):
        raise SystemExit("Private managed test socket required")
    state = json.loads((directory / "resource-manifest.json").read_text())
    if (state["repo"] != "panda-auth-server" or state["run"] != directory.name
            or state["status"] != "running" or state["postgres"] != "isolated"
            or state["uid"] != os.getuid()):
        raise SystemExit("Managed Auth Server run required")
    row = subprocess.check_output((*PSQL, "-c",
        "SELECT current_setting('data_directory'), system_identifier FROM pg_control_system()"), text=True)
    if row.strip() != f"{socket / 'pg'}|{state['system_id']}":
        raise SystemExit("Unexpected PostgreSQL cluster")
    return socket


def verify(port, token, allowed):
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as client:
        client.request("GET", "/v1/bamboo/entitlement", headers={
            "Authorization": "Bearer " + token, "X-Account-Subject": secrets.token_hex(16)})
        result = client.getresponse()
        if not allowed and result.status == 401:
            return
        if (allowed and result.status == 200 and "no-store" in result.getheader("Cache-Control", "")
                and json.load(result) == {"tier": "free", "expiresAt": None}):
            return
        raise RuntimeError("Unexpected Account entitlement response")


def verify_journeys(directory):
    expected = {"bamboo-control-legacy", "bamboo-control-shared", "bamboo-entry",
                "bamboo-entry-shared", "bamboo-entry-mfa"}
    if {p.name for p in directory.iterdir() if p.is_file()} != expected:
        raise RuntimeError("Incomplete Bamboo browser coverage")


def main():
    socket = cluster()
    subprocess.run(PSQL, check=True, input=b"""
CREATE ROLE panda_account_runtime LOGIN;
CREATE ROLE panda_account_admin_runtime LOGIN;
-- Account migration 040 grants notice functions to this role. The entry fixture never sends mail.
CREATE ROLE panda_account_team_mail NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE panda_account;
""")
    for migration in sorted((ACCOUNT / "db").glob("*.sql")):
        subprocess.run((*PSQL, "-d", "panda_account", "-f", migration), check=True,
                       env=dict(os.environ, PGOPTIONS="-c client_min_messages=warning"))
    sdk = dict(os.environ)
    sdk.pop("LD_LIBRARY_PATH", None)
    subprocess.run(("dotnet", "build", "PandaAccount.Server.csproj", "--no-restore",
                    "--disable-build-servers", "-m:1", "-p:UseSharedCompilation=false"),
                   cwd=ACCOUNT, env=sdk, check=True)
    token = secrets.token_hex(24)
    service = dict(sdk, Bamboo__EntitlementToken=token, Catalogue__ServiceToken=secrets.token_hex(24),
                   ConnectionStrings__Account=f"Host={socket};Port=5432;Database=panda_account;Username=panda_account_runtime",
                   Logging__LogLevel__Default="Warning")
    service["Logging__LogLevel__Microsoft.Hosting.Lifetime"] = "Information"
    with tempfile.TemporaryFile() as log:
        server = subprocess.Popen(("dotnet", "bin/Debug/net10.0/PandaAccount.Server.dll",
                                   "--urls", "http://127.0.0.1:0"), cwd=ACCOUNT,
                                  env=service, stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(200):
                match = re.search(rb"Now listening on: http://127\.0\.0\.1:(\d+)", os.pread(log.fileno(), 65536, 0))
                if server.poll() is not None:
                    raise RuntimeError("Account service exited")
                if match:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("Account service timed out")
            port = int(match[1])
            verify(port, service["Catalogue__ServiceToken"], False)
            verify(port, token, True)
            print("Isolated Account Free entitlement and credential separation verified", flush=True)
            with tempfile.TemporaryDirectory(dir=socket) as receipts:
                result = subprocess.run((sys.executable, "-IB", "scripts/verify_server.py", "test", "--filter",
                    "FullyQualifiedName~PandaAccountBrowserJointTests.BambooEntryUsesPairedAccountSite"),
                    cwd=ROOT, env=dict(os.environ, PANDA_ENTRY_ACCOUNT_ORIGIN=f"http://127.0.0.1:{port}",
                                       PANDA_ENTRY_ACCOUNT_TOKEN=token, PANDA_ENTRY_RESULTS=receipts))
                if result.returncode:
                    return result.returncode
                verify_journeys(Path(receipts))
                return 0
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    raise SystemExit(main())
