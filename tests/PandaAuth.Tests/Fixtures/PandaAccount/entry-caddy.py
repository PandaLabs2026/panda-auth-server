"""Run the checked-in Account pair on loopback with disposable test transports."""
import os
from pathlib import Path
import runpy
import sys


def paired_site(deploy):
    login = runpy.run_path(str(deploy / "prepare-aliyun-login.py"))
    pair, wire, sha = (login[key] for key in ("pair", "wire", "sha"))
    original = ((deploy / "sh02-ingress.caddy").read_bytes()
                + runpy.run_path(str(deploy / "sh02-first-launch-target.py"))["SITE_BODY"])
    home = pair["render"](original, sha(original), home_only=True)
    images = {key: pair["release"]["REGISTRY"] + key + "@sha256:" + "1" * 64
              for key in ("server", "web", "admin")}
    journal = wire({"attempt": "d7404a00-d280-4456-be6a-1715b21391ca", "images": images,
                    "composeDigest": "a" * 64, "siteDigest": sha(home)}) + b"\n"
    files = login["prepare"](home, journal, site_sha256=sha(home), journal_sha256=sha(journal),
                             admin_image=images["admin"], web_image=images["web"])
    site = pair["render"](files["login.caddy"], sha(files["login.caddy"]))
    for mode in ("open-registration", "open-recovery", "open-entry"):
        site = pair["render"](site, sha(site), transition=mode)
    return site.decode()


def run():
    root = Path.cwd()
    path = Path(os.environ["PANDA_ACCOUNT_PAIR_ROOT"])
    port, bridge = map(int, sys.argv[1:])
    if not (1024 < port < 65536 and 1024 < bridge < 65536 and
            root.parent == Path(os.environ["PGHOST"]) and root.name.startswith("account-admin-joint-")):
        raise ValueError("Only the disposable browser fixture is allowed")
    site = paired_site(path / "deploy")
    for original in (5200, 5211, 5212, 5213):
        site = site.replace(f"127.0.0.1:{original}", f"127.0.0.1:{bridge}")
    marker = "\naccount.pandacloud.cc {\n\troute {"
    assert site.count(marker) == 1
    tls = "\n\tbind 127.0.0.1\n\ttls edge.crt edge.key"
    # The mail sink exists only in the local harness. Browser sessions cannot
    # reach any other target. The Account route order and rewrites are unchanged.
    site = site.replace(marker, f"""
https://account.pandacloud.cc:{port} {{{tls}
    route {{
        handle /__fixture/mail {{
            reverse_proxy 127.0.0.1:{bridge} {{
                header_up -Cookie
            }}
        }}""")
    for host in ("bamboo", "auth"):
        site += f"""
https://{host}.pandacloud.cc:{port} {{{tls}
    reverse_proxy 127.0.0.1:{bridge}
}}
"""
    (root / "Caddyfile").write_text("{\nadmin off\nauto_https off\nlog {\noutput discard\n}\n}\n" + site)
    os.environ.update(XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root), GOMAXPROCS="2")
    # The two registered Linux builders install their system Caddy in different prefixes.
    for binary in (Path("/usr/bin/caddy"), Path("/usr/local/bin/caddy")):
        if binary.is_file() and os.access(binary, os.X_OK):
            info = binary.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError("Expected a system Caddy binary")
            os.execv(binary, ["caddy", "run", "--config", str(root / "Caddyfile")])
    raise RuntimeError("System Caddy is unavailable")


if __name__ == "__main__":
    run()
