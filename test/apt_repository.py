"""Exercise GitHub-style redirects, APT signatures and real dpkg in a disposable root."""
import filecmp
import gzip
import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading


SOURCE = Path(__file__).resolve().parents[1]
PACKAGES = ("wiretire-client", "wiretire-server")
ASSETS = ("InRelease", "Packages", "Packages.gz")


def run(*args, fails=False):
    result = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=60)
    if (result.returncode != 0) != fails:
        raise RuntimeError(f"{args} returned {result.returncode}\n{result.stdout}")
    return result.stdout


class Releases(SimpleHTTPRequestHandler):
    def do_GET(self):
        # Two test releases may have identical second-resolution mtimes.
        del self.headers["If-Modified-Since"]
        self.server.requests.append(self.path)
        if self.path.startswith("/releases/latest/download/"):
            self.send_response(302)
            self.send_header("Location", f"/releases/download/v{self.server.latest}/{self.path.split('/')[-1]}")
            self.end_headers()
        else:
            super().do_GET()

    def log_message(self, *args):
        pass


def release(version, server):
    Path("VERSION").write_text(version + "\n")
    out = Path("site/releases/download") / f"v{version}"
    out.mkdir(parents=True)
    for name in PACKAGES:
        for arch in ("amd64", "arm64"):
            control = Path("pkg/DEBIAN/control")
            control.parent.mkdir(parents=True, exist_ok=True)
            control.write_text(f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
                               "Maintainer: Test <test@example.invalid>\nDescription: test\n")
            deb = Path("dist/linux") / f"{name}_{version}_{arch}.deb"
            run("dpkg-deb", "--root-owner-group", "--build", "pkg", deb)
            shutil.copy(deb, out)

    run("make", "apt-repo")
    for asset in ASSETS:
        shutil.copy(Path("dist/apt") / asset, out)
    index = (out / "Packages").read_bytes()
    assert index == gzip.decompress((out / "Packages.gz").read_bytes())
    urls = {line.split()[1] for line in index.decode().splitlines() if line.startswith("Filename:")}
    assert urls == {f"download/v{version}/{deb.name}" for deb in out.glob("*.deb")}
    server.latest = version


def test(root, server):
    # No host sources, hooks, dpkg database or installation paths.
    for directory in ("etc/apt.conf.d", "etc/sources.list.d", "lists/partial", "archives/partial",
                      "dpkg/var/lib/dpkg", "dist/linux"):
        Path(directory).mkdir(parents=True)
    status = root / "dpkg/var/lib/dpkg/status"
    status.touch()
    os.environ["APT_CONFIG"] = str(root / "apt.conf")
    Path("apt.conf").write_text(f"""
Dir::Etc "{root}/etc";
Dir::State "{root}";
Dir::State::status "{status}";
Dir::Cache "{root}";
Dir::Log "{root}";
Dir::Bin::dpkg "/usr/bin/dpkg";
DPkg::Options {{ "--root={root}/dpkg"; "--force-not-root"; }};
Acquire::Languages "none";
Acquire::http::Proxy "DIRECT";
Acquire::Retries "0";
APT::Architectures {{ "amd64"; "arm64"; }};
APT::Update::Error-Mode "any";
""")
    base = f"http://127.0.0.1:{server.server_port}/releases/"
    Path("etc/sources.list.d/wiretire.sources").write_text(
        f"Types: deb\nURIs: {base}\nSuites: latest/download/\nSigned-By: {root}/docs/wiretire.asc\n")
    shutil.copy(SOURCE / "Makefile", ".")
    Path("VERSION").write_text("1.0.0\n")
    Path("packaging/linux").mkdir(parents=True)
    for script in ("apt-index.sh", "apt-repo.sh"):
        shutil.copy(SOURCE / "packaging/linux" / script, "packaging/linux")

    # Seed an unprotected test key so no interactive pinentry is needed.
    home = root.parent / "config/wiretire-release/apt-gnupg"
    home.mkdir(parents=True, mode=0o700)
    os.environ.update(HOME=str(root.parent), XDG_CONFIG_HOME=str(root.parent / "config"), GNUPGHOME=str(home))
    os.environ.pop("WIRETIRE_VERSION", None)
    run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
        "--quick-generate-key", "WireTire APT Test", "rsa3072", "sign", "0")
    run("make", "apt-keygen")
    key = Path("docs/wiretire.asc").read_bytes()
    run("make", "apt-keygen")
    assert key == Path("docs/wiretire.asc").read_bytes()
    run("make", "apt-repo", "WIRETIRE_VERSION=1.0.0", fails=True)
    arch = run("dpkg", "--print-architecture").strip()
    for version, action in (("1.0.0", ["install", *PACKAGES]), ("1.0.1", ["upgrade"])):
        release(version, server)
        run("apt-get", "update")
        run("apt-get", "-y", *action)
        for name in PACKAGES:
            assert f"/releases/download/v{version}/{name}_{version}_{arch}.deb" in server.requests
            installed = run("dpkg-query", f"--admindir={status.parent}", "-W",
                            "-f=${Status} ${Version}", name)
            assert installed == f"install ok installed {version}"
        print(f"APT installed both packages at {version} ({arch})")

    other = "arm64" if arch == "amd64" else "amd64"
    for name in PACKAGES:
        run("apt-get", "download", f"{name}:{other}")
        filename = f"{name}_1.0.1_{other}.deb"
        assert filecmp.cmp(filename, Path("dist/linux") / filename, shallow=False)
    print(f"APT downloaded both {other} packages")

    # The filename alone must not be sufficient to get an old package signed.
    shutil.copy("dist/linux/wiretire-client_1.0.0_amd64.deb",
                "dist/linux/wiretire-client_1.0.1_amd64.deb")
    assert "expected Version: 1.0.1" in run("make", "apt-repo", fails=True)

    signed = Path("site/releases/download/v1.0.1/InRelease")
    signed.write_bytes(signed.read_bytes().replace(b"Architectures: amd64 arm64", b"Architectures: arm64 amd64"))
    run("apt-get", "update", fails=True)
    print("APT rejected modified InRelease")


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("Run as an unprivileged user")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "repo"
        root.mkdir()
        os.chdir(root)
        handler = partial(Releases, directory=str(root / "site"))
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            server.requests = []
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                test(root, server)
            finally:
                server.shutdown()
