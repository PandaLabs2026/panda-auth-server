"""Exercise the compiled identity preview with an ephemeral loopback listener."""
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import time
from urllib.parse import urlsplit


def endpoint(child, metadata):
    for _ in range(200):
        if child.poll() is not None:
            raise RuntimeError("preview exited before startup")
        try:
            data = json.loads(metadata.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            time.sleep(0.05)
            continue
        uri = urlsplit(data["origin"])
        if (data["fixture"] != "server-identity-views" or not uri.port or
                uri.geturl() != f"https://127.0.0.1:{uri.port}"):
            raise ValueError("unexpected preview listener")
        return uri.port
    raise TimeoutError("preview startup")


def smoke():
    project = Path(__file__).resolve().parent
    root = project.parents[1]
    resources = Path(os.environ["TMPDIR"])
    run = Path(os.environ["PANDALABS_TEMP_ROOT"]) / os.environ["PANDALABS_TEST_RUN"]
    if (os.environ.get("PANDALABS_MANAGED_EXECUTION") != "1" or resources != run / "resources"
            or resources.resolve() != resources or (resources / ".owner").read_text() != run.name):
        raise ValueError("expected managed test resources")
    metadata = resources / "preview.json"
    if os.path.lexists(metadata):
        raise FileExistsError(metadata)
    dll = project / "bin/Debug/net10.0/PandaAuth.Server.IdentityViewHost.dll"
    with subprocess.Popen(["dotnet", dll, root, metadata], cwd=root) as child:
        try:
            port = endpoint(child, metadata)
            # The preview creates a one-use self-signed certificate. No credentials or redirects.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            client = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=context)
            try:
                client.request("GET", "/fixture/login")
                response = client.getresponse()
                if response.status != 200 or b'aria-labelledby="identity-title"' not in response.read():
                    raise RuntimeError("login view missing")
            finally:
                client.close()
        finally:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
    if child.returncode != 0:
        raise RuntimeError("preview shutdown failed")
    with socket.socket() as probe:
        probe.settimeout(2)
        try:
            probe.connect(("127.0.0.1", port))
        except ConnectionRefusedError:
            print(f"Identity preview verified, PID {child.pid} exited, port {port} closed")
        else:
            raise RuntimeError("listener still active")


if __name__ == "__main__":
    smoke()
