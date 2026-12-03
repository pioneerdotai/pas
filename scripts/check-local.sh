#!/usr/bin/env bash
# Run from the CLI project root with both debug binaries built.
set -euo pipefail

database="pioneer_apps_cli_test_$(date +%s)_$$"
createdb "$database"
trap 'dropdb "$database"' EXIT
export DATABASE_URL="postgresql://$(id -un)@localhost/$database"
export REGISTRY_DEVELOPER_DATABASE_URL="$DATABASE_URL"
export REGISTRY_BIN=${REGISTRY_BIN:-../pioneer-apps-registry/target/debug/pioneer-apps-registry}
export CLI_BIN=${CLI_BIN:-target/debug/pas}
export APP_ARCHIVE=${APP_ARCHIVE:-../pioneer-apps/pioneer-sheets/dist/sheets-0.1.0.tar.gz}
"$REGISTRY_BIN" migrate

python3 - <<'PY'
import json
import hashlib
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import re
import select
import tarfile
import io
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

def request(path, status, *, method="GET", token=None, body=None, headers=None):
    headers = dict(headers or {})
    if isinstance(body, dict):
        body = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        with urlopen(Request(url + path, body, headers, method=method), timeout=15) as result:
            assert result.status == status
            data = result.read()
            return json.loads(data) if data else None
    except HTTPError as error:
        assert error.code == status, (path, status, error.code, error.read())
        if status in (429, 503):
            assert int(error.headers["Retry-After"]) > 0
        if status in (409, 429, 503):
            return json.loads(error.read())["error"]

def wait_ready(server):
    for _ in range(50):
        try:
            request("healthz", 204)
            return
        except URLError:
            if server.poll() is not None:
                break
            time.sleep(.1)
    raise RuntimeError("Registry startup timed out")

source_archive = Path(os.environ["APP_ARCHIVE"]).resolve()
app_slug = "northstar-sheets"
with tempfile.TemporaryDirectory() as work:
    archive = Path(work) / source_archive.name
    with tarfile.open(source_archive, "r:gz") as source, tarfile.open(archive, "w:gz") as output:
        for entry in source:
            if len(Path(entry.name).parts) == 2 and Path(entry.name).name == "app.json":
                with source.extractfile(entry) as manifest_file:
                    manifest = json.load(manifest_file)
                manifest["slug"] = app_slug
                content = json.dumps(manifest).encode()
                entry.size = len(content)
                output.addfile(entry, io.BytesIO(content))
            elif entry.isfile():
                with source.extractfile(entry) as payload:
                    output.addfile(entry, payload)
            else:
                output.addfile(entry)
    os.environ["REGISTRY_ARTIFACT_DIR"] = work + "/artifacts"
    os.environ["PIONEER_APPS_CONFIG"] = work + "/profile.json"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}/"
    os.environ["PIONEER_APPS_REGISTRY_URL"] = url
    with subprocess.Popen([os.environ["REGISTRY_BIN"], "serve", "--bind", f"127.0.0.1:{port}"]) as server:
        try:
            wait_ready(server)
            request("v1/developers/northstar-dev/publication/check", 401, method="POST")

            def cli_input(text, env=None):
                return subprocess.run([os.environ["CLI_BIN"]], input=text, capture_output=True,
                                      text=True, check=True, env=env)

            rejected = cli_input("1\nNorthstar Dev\nadmin\n")
            assert "This slug is reserved" in rejected.stderr
            assert "Private contact email" not in rejected.stdout and "Recovery phrase" not in rejected.stdout
            request("v1/developers/availability?slug=UPPERCASE", 400)
            assert request("v1/developers/availability?slug=admin", 409) == "slug_reserved"
            request("v1/developers/availability?slug=pioneer", 204)

            result = cli_input(f"1\nNorthstar Dev\nadmin\n\n\ncontact@example.test\n1\n1\n{archive}\n0\n")
            for message in ["Connected as @northstar-dev.", "Published Sheets 0.1.0"]:
                assert message in result.stdout, result.stderr
            assert "Signing " in result.stderr
            assert "100%" in result.stderr
            assert "Waiting for Registry response" in result.stderr
            assert "A valid contact email is required." in result.stderr
            assert "unable to recover your developer account or manage its apps" in result.stderr
            phrase = re.search(r"Recovery phrase \(12 words\): ([a-z ]+)", result.stdout)[1]
            assert len(phrase.split()) == 12
            profile = Path(os.environ["PIONEER_APPS_CONFIG"])
            assert phrase not in profile.read_text()
            previous = json.loads(profile.read_text())["session"]
            app_artifacts = Path(os.environ["REGISTRY_ARTIFACT_DIR"]) / "apps" / app_slug
            with archive.open("rb") as package:
                original_digest = hashlib.file_digest(package, "sha256").hexdigest()
            assert (app_artifacts / original_digest).is_file()
            device_public = request(f"v1/apps/{app_slug}/releases/0.1.0/signature", 200)["public_key"]
            result = cli_input("2\n1\n1\n3\n0\n")
            assert "Sheets is now private." in result.stdout, result.stderr
            request(f"v1/apps/{app_slug}", 404)
            request("v1/developers/northstar-dev/apps", 401)
            request("v1/developers/northstar-dev/apps", 401, method="POST",
                    token=previous["token"], body=b"unsigned")

            result = cli_input("2\n1\n2\n1\n0\n")
            ci_key = re.search(r"PAS_SIGNING_KEY: ([0-9a-f]{64})", result.stdout)[1]
            ci_public = re.search(r"Public key: ([0-9a-f]{64})", result.stdout)[1]
            ci_keys_path = f"v1/developers/northstar-dev/apps/{app_slug}/ci-keys"
            request(ci_keys_path, 401)
            assert request(ci_keys_path, 200, token=previous["token"]) == [ci_public]
            request("v1/developers/northstar-dev/apps", 413, method="POST", body=b"", headers={
                "Content-Length": str(256 * 1024 * 1024 + 1),
                "Pas-Public-Key": ci_public, "Pas-Signature": "00" * 64, "Pas-Sha256": "00" * 32,
            })
            ci_env = dict(os.environ, PAS_DEVELOPER="northstar-dev", PAS_SIGNING_KEY=ci_key)
            package = Path(work) / "ci.tar.gz"
            def fixture(slug, version):
                manifest = json.dumps({
                    "slug": slug, "name": "Sheets", "version": version,
                    "shortDescription": "Signed publication fixture", "developer": {"name": "Pioneer"},
                }).encode()
                with tarfile.open(package, "w:gz") as tar:
                    entry = tarfile.TarInfo("package/app.json")
                    entry.size = len(manifest)
                    tar.addfile(entry, io.BytesIO(manifest))
            def ci_publish(env=ci_env):
                return subprocess.run([os.environ["CLI_BIN"], "publish", str(package)],
                                      env=env, text=True, capture_output=True)
            def set_test_publication_time(expression):
                subprocess.run(["psql", "-Xq", "-v", "ON_ERROR_STOP=1", os.environ["DATABASE_URL"],
                                "-c", "UPDATE app_release SET published_at = " + expression +
                                " WHERE published_at IS NOT NULL"], check=True)

            fixture(app_slug, "0.2.0")
            result = ci_publish()
            assert result.returncode != 0 and "once every 30 minutes" in result.stderr
            assert "Try again in" in result.stderr
            assert "Checking whether the Registry can accept this upload" in result.stderr
            assert "Uploading " not in result.stderr
            set_test_publication_time("now() - interval '31 minutes'")
            fixture("other-app", "0.2.0")
            assert ci_publish().returncode != 0
            fixture(app_slug, "0.2.0")
            result = ci_publish()
            assert result.returncode == 0, result.stderr
            assert result.stdout == f"Published Sheets 0.2.0 ({app_slug}).\n"
            assert "100%" in result.stderr and "Waiting for Registry response" in result.stderr
            assert not (app_artifacts / original_digest).exists()
            assert len([path for path in app_artifacts.iterdir() if path.name != ".publication.lock"]) == 1
            set_test_publication_time("now() - interval '31 minutes'")
            def retry_original():
                return subprocess.run([os.environ["CLI_BIN"], "publish", str(archive)],
                                      env=ci_env, text=True, capture_output=True)
            result = retry_original()
            assert result.returncode != 0 and "newer than the current release" in result.stderr
            assert not (app_artifacts / original_digest).exists()
            result = ci_publish()
            assert result.returncode != 0 and "upload attempt limit" in result.stderr
            set_test_publication_time("now()")

            recovery = "v1/developers/northstar-dev/recovery"
            before = request(recovery, 200, method="POST")["nonce"]
            result = cli_input(f"3\nnorthstar-dev\n{phrase}\n0\n")
            assert request(recovery, 200, method="POST")["nonce"] != before
            current = json.loads(profile.read_text())["session"]
            assert current["token"] != previous["token"]
            assert current["device_key"] != previous["device_key"]
            request("v1/developers/northstar-dev/apps", 401, token=previous["token"])
            assert ci_publish(dict(ci_env, PAS_SIGNING_KEY=previous["device_key"])).returncode != 0
            result = ci_publish()
            assert result.returncode != 0 and "once every 30 minutes" in result.stderr
            managed = f"v1/developers/northstar-dev/apps/{app_slug}"
            request(managed, 204, method="PATCH", token=current["token"], body={"visibility": "public"})
            assert request(f"v1/apps/{app_slug}", 200)["developer"]["slug"] == "northstar-dev"
            signed = request(f"v1/apps/{app_slug}/releases/0.2.0/signature", 200)
            assert signed["public_key"] == ci_public
            request(f"v1/apps/{app_slug}/releases/0.1.0", 404)
            request(f"v1/apps/{app_slug}/releases/0.1.0/archive", 404)
            request(f"v1/apps/{app_slug}/releases/0.1.0/signature", 404)
            registration = {"name": "Missing Email", "slug": "missing-email",
                            "recovery_key": device_public, "device_key": ci_public}
            request("v1/developers", 400, method="POST", body=registration)
            request("v1/developers", 400, method="POST", body=dict(registration, email="   "))
            for _ in range(2):
                request("v1/developers", 400, method="POST", body=registration)
            assert request("v1/developers", 429, method="POST", body=registration,
                           headers={"X-Real-IP": "192.0.2.10"}) == "registration_rate_limit"
            assert "email" not in request(f"v1/apps/{app_slug}", 200)["developer"]
            result = cli_input("2\n1\n2\n2\n1\n0\n")
            assert "CI signing key revoked." in result.stdout, result.stderr
            assert request(ci_keys_path, 200, token=current["token"]) == []
            assert ci_publish().returncode != 0
            assert request(f"v1/apps/{app_slug}/releases/0.2.0/signature", 200) == signed
        finally:
            server.terminate()
    # Simulate the previous archive still being present after an interrupted cleanup.
    (app_artifacts / original_digest).write_bytes(b"superseded archive")
    with subprocess.Popen([os.environ["REGISTRY_BIN"], "serve", "--bind", f"127.0.0.1:{port}"]) as server:
        try:
            wait_ready(server)
            assert not (app_artifacts / original_digest).exists()
            assert request(f"v1/apps/{app_slug}/releases/0.2.0/signature", 200) == signed
            assert len([path for path in app_artifacts.iterdir() if path.name != ".publication.lock"]) == 1
            # The revoked CI key cannot preflight. The recovered device can, and
            # its publication still sees the cooldown from before the restart.
            device_env = dict(ci_env, PAS_SIGNING_KEY=current["device_key"])
            result = ci_publish(device_env)
            assert result.returncode != 0 and "once every 30 minutes" in result.stderr
            for reserved in ("admin", "free-porn"):
                assert request("v1/developers", 409, method="POST",
                               body=dict(registration, slug=reserved, email="contact@example.test")) == "slug_reserved"

            set_test_publication_time("now() - interval '31 minutes'")
            for reserved in ("docs", "free-porn"):
                fixture(reserved, "0.1.0")
                result = ci_publish(device_env)
                assert result.returncode != 0 and "slug is reserved" in result.stderr
                request(f"v1/apps/{reserved}", 404)

            fixture("support-tools", "0.1.0")
            result = ci_publish(device_env)
            assert result.returncode == 0, result.stderr
            request("v1/apps/support-tools", 200)

            pioneer_config = Path(work) / "pioneer.json"
            pioneer_env = dict(os.environ, PIONEER_APPS_CONFIG=str(pioneer_config))
            result = cli_input("1\nPioneer\nnorthstar-dev\npioneer\npioneer@example.test\n1\n0\n", pioneer_env)
            assert "already taken" in result.stderr
            assert "Connected as @pioneer." in result.stdout, result.stderr
            assert request("v1/developers/availability?slug=pioneer", 409) == "developer_slug_taken"
            pioneer_key = json.loads(pioneer_config.read_text())["session"]["device_key"]
            fixture("docs", "0.1.0")
            result = ci_publish(dict(device_env, PAS_DEVELOPER="pioneer", PAS_SIGNING_KEY=pioneer_key))
            assert result.returncode == 0, result.stderr
            assert request("v1/apps/docs", 200)["developer"]["slug"] == "pioneer"

            laptop_config = Path(work) / "laptop.json"
            laptop_env = dict(os.environ, PIONEER_APPS_CONFIG=str(laptop_config))
            with subprocess.Popen([os.environ["CLI_BIN"]], env=laptop_env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as laptop:
                try:
                    laptop.stdin.write(b"3\npioneer\nWork laptop\n0\n")
                    laptop.stdin.flush()
                    output = bytearray()
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        if select.select([laptop.stdout], [], [], .1)[0]:
                            chunk = os.read(laptop.stdout.fileno(), 4096)
                            assert chunk, "Laptop exited before showing a pairing code"
                            output.extend(chunk)
                            match = re.search(rb"Pairing code: ([a-f0-9-]{19})", output)
                            if match:
                                break
                    else:
                        raise AssertionError("Pairing code was not displayed")
                    code = match[1].decode()
                    assert not laptop_config.exists()
                    approval = f"4\n1\n{code}\n1\n0\n"
                    assert "invalid, expired or already used" in cli_input(approval).stderr
                    with ThreadPoolExecutor(2) as clients:
                        approvals = list(clients.map(lambda _: cli_input(approval, pioneer_env), range(2)))
                    assert sum("Device approved." in response.stdout for response in approvals) == 1
                    assert sum("invalid, expired or already used" in response.stderr for response in approvals) == 1
                    remaining, _ = laptop.communicate(timeout=10)
                    assert laptop.returncode == 0 and b"Connected as @pioneer." in output + remaining
                finally:
                    if laptop.poll() is None:
                        laptop.kill()
            assert "invalid, expired or already used" in cli_input(approval, pioneer_env).stderr
            owner = json.loads(pioneer_config.read_text())["session"]
            laptop_session = json.loads(laptop_config.read_text())["session"]
            assert laptop_session["device_key"] != owner["device_key"]
            devices = "v1/developers/pioneer/devices"
            for session in (owner, laptop_session):
                assert {d["name"] for d in request(devices, 200, token=session["token"])} == {"Registered device", "Work laptop"}

            set_test_publication_time("now() - interval '31 minutes'")
            fixture("paired-tools", "0.1.0")
            laptop_ci = dict(device_env, PAS_DEVELOPER="pioneer", PAS_SIGNING_KEY=laptop_session["device_key"])
            result = ci_publish(laptop_ci)
            assert result.returncode == 0, result.stderr

            result = cli_input("4\n2\n1\n1\n0\n", pioneer_env)
            assert "Access revoked for Work laptop." in result.stdout, result.stderr
            request(devices, 401, token=laptop_session["token"])
            request("v1/developers/pioneer/apps", 401, token=laptop_session["token"])
            assert "invalid, expired or revoked" in ci_publish(laptop_ci).stderr
            assert [d["name"] for d in request(devices, 200, token=owner["token"])] == ["Registered device"]
            set_test_publication_time("now() - interval '31 minutes'")
            fixture("paired-tools", "0.2.0")
            result = ci_publish(dict(device_env, PAS_DEVELOPER="pioneer", PAS_SIGNING_KEY=pioneer_key))
            assert result.returncode == 0, result.stderr
        finally:
            server.terminate()
    print("Recovery, signed publication, archive replacement, restart cleanup, CI scope, device pairing and revocation passed.")
PY
