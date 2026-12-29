"""Signed registry, deterministic builds, rollback and a real HTTPS replica."""
import json
import ssl
from http.client import HTTPSConnection
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from kelp_qa import service


def run(root, binaries):
    secret, store = root / "key", root / "origin"
    src = Path(__file__).resolve().parents[1] / "examples"
    shutil.copytree(src / "assets", root / "assets")
    spec = root / "catalog.json"
    data = json.loads((src / spec.name).read_text())

    def admin(*args, ok=True):
        result = subprocess.run([binaries / "nemo-registry", *args], capture_output=True)
        assert (result.returncode == 0) == ok, (args[0], result.stderr)
        return result.stdout.decode().strip()

    def publish(ok=True):
        spec.write_text(json.dumps(data))
        return admin("publish", store, secret, spec, ok=ok)

    pk = admin("keygen", secret)
    admin("keygen", secret, ok=False)
    first = publish()
    data["items"].reverse()
    assert first == publish()
    state = store / "state.json"
    original = state.read_bytes()
    custom = data["items"][0]
    for patch in (dict(id=1), dict(id=5), dict(id=101), dict(stack=0),
                  dict(dependencies=["missing"]), dict(dependencies=["seaweed"]),
                  dict(texture="../key"), dict(stack=500), dict(version=0)):
        data["items"][0] = dict(custom, **patch)
        publish(False)
        assert state.read_bytes() == original
    data["items"][0] = custom
    data["items"].append(dict(custom, key="kelp"))
    second = publish()
    assert first != second
    assert admin("rollback", store, pk, first) == first
    data["items"].pop()
    publish(False)
    assert json.loads(state.read_bytes())["active"] == first
    admin("verify", store, "0"*64, first, ok=False)
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1",
                    "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", key,
                    "-out", cert], check=True, stderr=subprocess.PIPE)
    key.chmod(0o600)
    cfg = root / "nemo.json"
    cfg.write_text(json.dumps(dict(
        listen="127.0.0.1:0", game="127.0.0.1:64645", login_host="localhost",
        certificate=str(cert), private_key=str(key),
        registry=dict(root=str(store), public_key=pk, release=first))))
    replica = root / "replica"
    with service([binaries / "nemo", cfg], os.environ) as status:
        port = status["listen"].split(":")[-1]
        for _ in range(2):
            subprocess.run([binaries / "examples/sync", replica, pk, first, cert, port],
                           check=True)
    admin("verify", replica, pk, first)
    m = json.loads((store / first).read_bytes())
    for name in [m["items"], m["assets"]["leaf.txt"], first+".sig", first]:
        p = store / name
        saved = p.read_bytes()
        p.write_bytes(saved[:-1])
        admin("verify", store, pk, first, ok=False)
        p.write_bytes(saved)
    data["items"].extend(dict(custom, key=name) for name in
                         ["kelp"] + ["leaf%03d" % i for i in range(80)])
    base = publish()
    data["items"][-1]["version"] = 2
    target = publish()
    config = json.loads(cfg.read_text())
    config["registry"]["release"] = target
    config["registry_delta"] = dict(base_release=base, max_bytes=8192)
    cfg.write_text(json.dumps(config))
    source_hash, target_hash = [json.loads((store / i).read_bytes())["items"]
                                for i in (base, target)]
    with service([binaries / "nemo", cfg], os.environ) as status:
        client = HTTPSConnection("localhost", int(status["listen"].split(":")[-1]),
                                 context=ssl.create_default_context(cafile=cert), timeout=5)
        try:
            client.request("GET", f"/cache/registry/delta/{source_hash}/{target_hash}.nmd1")
            response = client.getresponse()
            patch = response.read()
            assert response.status == 200 and patch.startswith(b"NMD1")
            assert len(patch) <= 8192 and len(patch) < (store / target_hash).stat().st_size
            client.request("GET", "/cache/registry/items.dat")
            full = client.getresponse()
            assert full.status == 200 and full.read() == (store / target_hash).read_bytes()
        finally:
            client.close()
    state.rename(root / "backup")
    publish(False)
    print("PASS signed publication, HTTPS sync, slot checks, rollback, tamper rejection")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp), Path(sys.argv[1]).resolve())
