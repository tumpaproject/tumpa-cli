"""Offline tests for the Windows release boundaries. No token or network needed."""

import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging/windows"))
import release
import sign


class WindowsRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def test_exact_inputs(self):
        archive = self.work / "input.zip"
        with ZipFile(archive, "w") as z:
            for name in release.FILES:
                z.writestr(name, name)
            z.writestr("../outside", "extra")
        with self.assertRaises(SystemExit):
            release.extract(archive, self.work, release.FILES)
        self.assertEqual(list(self.work.iterdir()), [archive])

    @patch("release.api")
    def test_wrong_commit_cannot_reach_download(self, api):
        api.return_value = {"conclusion": "success", "head_sha": "other"}
        with self.assertRaises(SystemExit):
            release.fetch("token", "v1.0.0", "commit", 123, self.work)
        api.assert_called_once()

    @patch("release.subprocess.run")
    def test_provenance_before_extraction(self, run):
        def api(token, endpoint, download=None):
            if endpoint == "actions/runs/123":
                return dict(head_sha="commit", head_branch="v1.0.0", conclusion="success",
                            path=".github/workflows/publish.yml")
            if endpoint.startswith("actions/runs/123/artifacts"):
                return {"artifacts": [dict(name=release.ARTIFACT, id=1, expired=False)]}
            if endpoint == "actions/artifacts/1/zip":
                data = io.BytesIO()
                with ZipFile(data, "w") as z:
                    for name in release.FILES:
                        z.writestr(name, "bytes")
                with ZipFile(download, "w") as z:
                    z.writestr(release.ARTIFACT + ".zip", data.getvalue())
                return
            self.assertTrue(endpoint.startswith("attestations/sha256:"))
            return {"attestations": [{"bundle": {}}]}

        run.side_effect = subprocess.CalledProcessError(1, "gh")
        with patch("release.api", api), self.assertRaises(subprocess.CalledProcessError):
            release.fetch("token", "v1.0.0", "commit", 123, self.work)
        self.assertFalse((self.work / "tcli.exe").exists())
        command = run.call_args.args[0]
        self.assertIn("refs/tags/v1.0.0", command)
        self.assertIn("commit", command)
        self.assertIn(release.REPO + "/.github/workflows/publish.yml", command)
        self.assertTrue(run.call_args.kwargs["check"])

    @patch.dict(os.environ, HARICA_SHA256="0" * 64)
    @patch("sign.subprocess.run")
    def test_valid_signature_without_timestamp_is_rejected(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "Number of verified signatures: 1\n")
        with self.assertRaisesRegex(SystemExit, "timestamp check failed"):
            sign.verify("tcli.exe")

    @patch("release.api")
    def test_draft_only(self, api):
        item = {"tag_name": "v1.0.0", "draft": False, "assets": []}
        api.return_value = [item]
        with self.assertRaisesRegex(SystemExit, "draft release"):
            release.upload("token", "v1.0.0", self.work)
        item.update(draft=True, assets=[{"name": "unsigned.zip", "digest": "xyz"}])
        with self.assertRaisesRegex(SystemExit, "Unexpected ZIP"):
            release.upload("token", "v1.0.0", self.work)
        self.assertEqual(api.call_count, 2)

    @patch("release.api")
    def test_mismatch_stops_upload(self, api):
        setup, _ = release.names("1.0.0")
        (self.work / setup).write_bytes(b"installer")
        api.side_effect = [
            [dict(id=12, tag_name="v1.0.0", draft=True, assets=[])],
            {"digest": "sha256:bad"},
        ]
        with self.assertRaisesRegex(SystemExit, "digest mismatch"):
            release.upload("token", "v1.0.0", self.work)


if __name__ == "__main__":
    unittest.main()
