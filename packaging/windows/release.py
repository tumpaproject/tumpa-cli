"""Build a Windows release locally, then optionally attach it to a draft."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile, ZIP_DEFLATED

from sign import sign, verify

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REPO = "tumpaproject/tumpa-cli"
ARTIFACT = "tumpa-cli-x86_64-pc-windows-msvc"
PROGRAMS = ("tcli.exe", "tclig.exe", "tumpa-pinentry.exe")
FILES = (*PROGRAMS, "tumpa-wsl", "windows.md", "LICENSE")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def api(token, endpoint, *, download=None, upload=None):
    host = "uploads" if upload else "api"
    url = f"https://{host}.github.com/repos/{REPO}/{endpoint}"
    args = ["curl", "-q", "--fail-with-body", "--silent", "--show-error",
            "--proto", "=https", "--header", "@-"]
    if upload:
        args += ["--header", "Content-Type: application/octet-stream",
                 "--data-binary", "@" + str(upload)]
    if download:
        args += ["--location", "--output", download]
    headers = f"Authorization: Bearer {token}\nAccept: application/vnd.github+json\n"
    response = subprocess.run(args + [url], input=headers, text=True,
                              stdout=subprocess.PIPE, check=True)
    if not download:
        return json.loads(response.stdout)


def extract(archive, directory, expected):
    # Never use archive-supplied paths for output or extract extra members.
    with ZipFile(archive) as z:
        if sorted(z.namelist()) != sorted(expected):
            raise SystemExit(f"Unexpected ZIP contents in {archive}: {z.namelist()}")
        for item in z.infolist():
            if stat.S_ISLNK(item.external_attr >> 16) or item.file_size > 256 * 1024**2:
                raise SystemExit(f"Unsafe ZIP member: {item.filename}")
            with z.open(item) as src, (directory / item.filename).open("xb") as dst:
                shutil.copyfileobj(src, dst)


def fetch(token, tag, commit, run_id, work):
    run = api(token, f"actions/runs/{run_id}")
    if (run["conclusion"] != "success" or run["head_sha"] != commit
            or run["path"] != ".github/workflows/publish.yml"
            or run["head_branch"] != tag):
        raise SystemExit("Expected a successful Publish run for the checked-out release tag")
    items = api(token, f"actions/runs/{run_id}/artifacts?name={ARTIFACT}")["artifacts"]
    items = [a for a in items if a["name"] == ARTIFACT and not a["expired"]]
    if len(items) != 1:
        raise SystemExit("Expected exactly one unexpired Windows artifact")
    outer = work / "artifact.zip"
    api(token, f"actions/artifacts/{items[0]['id']}/zip", download=outer)
    archive = work / (ARTIFACT + ".zip")
    extract(outer, work, [archive.name])
    records = api(token, "attestations/sha256:" + digest(archive))["attestations"]
    if not records:
        raise SystemExit("Missing build provenance")
    bundle = work / "provenance.jsonl"
    bundle.write_text("".join(json.dumps(a["bundle"]) + "\n" for a in records))
    subprocess.run([
        "gh", "attestation", "verify", archive, "--bundle", bundle, "--repo", REPO,
        "--signer-workflow", REPO + "/.github/workflows/publish.yml",
        "--source-ref", "refs/tags/" + tag, "--source-digest", commit,
        "--deny-self-hosted-runners",
    ], check=True)
    extract(archive, work, FILES)


def names(version):
    return f"Tumpa-CLI-{version}-x64-Setup.exe", f"tumpa-cli-{version}-windows-x86_64.zip"


def manifest(directory, version):
    return "".join(f"{digest(directory / name)}  {name}\n" for name in names(version))


def package(work, version, output):
    setup, portable = names(version)
    sign([work / file for file in PROGRAMS])
    with ZipFile(work / portable, "x", ZIP_DEFLATED) as z:
        for name in FILES:
            z.write(work / name, name)
    subprocess.run([
        "makensis", "-NOCONFIG", "-NOCD", "-WX", "-V3", f"-DVERSION={version}",
        f"-DSIGN_SCRIPT={HERE / 'sign.py'}", f"-DCONFIG_SCRIPT={HERE / 'configure.ps1'}",
        HERE / "installer.nsi",
    ], cwd=work, check=True)
    sign([work / setup])
    (work / "SHA256SUMS").write_text(manifest(work, version))
    output.mkdir()
    for name in (setup, portable, "SHA256SUMS"):
        (work / name).rename(output / name)
    print(f"Release files ready for Windows testing in {output}")


def check(output, version):
    setup, portable = names(version)
    if (output / "SHA256SUMS").read_text() != manifest(output, version):
        raise SystemExit("Release checksums have changed")
    verify(output / setup)
    with TemporaryDirectory() as tmp:
        extract(output / portable, Path(tmp), FILES)
        for file in PROGRAMS:
            verify(Path(tmp) / file)


def upload(token, tag, output):
    drafts = [r for r in api(token, "releases?per_page=100")
              if r["tag_name"] == tag and r["draft"]]
    if len(drafts) != 1:
        raise SystemExit(f"Expected one draft release for {tag}")
    release = drafts[0]
    existing = {a["name"]: a["digest"] for a in release["assets"]}
    assets = [*names(tag[1:]), "SHA256SUMS"]
    if (output / "SHA256SUMS.asc").exists():
        assets.append("SHA256SUMS.asc")
    if any(n.lower().endswith((".zip", ".exe")) and n not in assets for n in existing):
        raise SystemExit("Unexpected ZIP or executable in draft")
    for name in assets:
        path = output / name
        expected = "sha256:" + digest(path)
        # Allow safe retries after a partial upload. Never overwrite an asset.
        if name in existing:
            actual = existing[name]
        else:
            actual = api(token, f"releases/{release['id']}/assets?name={name}",
                         upload=path)["digest"]
        if actual != expected:
            raise SystemExit(f"Draft asset digest mismatch for {name}")
    print("Verified draft assets. Review and publish manually.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "verify", "upload"])
    parser.add_argument("tag")
    parser.add_argument("--run-id", type=int)
    args = parser.parse_args()
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or args.tag != "v" + version:
        parser.error("Expected a vMAJOR.MINOR.PATCH tag matching Cargo.toml")
    parent = ROOT / "target" / "windows-release"
    output = parent / args.tag
    token = os.environ.pop("GH_TOKEN", None)
    if args.action in ("build", "upload") and not token:
        parser.error("Set GH_TOKEN for GitHub REST API requests")
    if args.action == "build":
        if not args.run_id:
            parser.error("build requires --run-id")
        if output.exists():
            parser.error(f"Move the previous build out of {output} before rebuilding")
        commit = subprocess.check_output(["git", "rev-parse", f"refs/tags/{args.tag}^{{commit}}"],
                                         cwd=ROOT, text=True).strip()
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        if head != commit:
            parser.error("Check out the release tag before building")
        subprocess.run(["git", "diff", "--exit-code", commit, "--", "packaging/windows",
                        "Cargo.toml"], cwd=ROOT, check=True)
        parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=parent) as tmp:
            fetch(token, args.tag, commit, args.run_id, Path(tmp))
            package(Path(tmp), version, output)
    else:
        check(output, version)
        if args.action == "upload":
            upload(token, args.tag, output)


if __name__ == "__main__":
    main()
