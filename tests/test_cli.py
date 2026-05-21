from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from secretctl import cli


class SecretCtlCliTests(unittest.TestCase):
    def run_in_tempdir(self, callback):
        previous = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                callback(Path(tmp))
            finally:
                os.chdir(previous)

    def test_init_creates_manifest_and_gitignore(self):
        def scenario(_tmp: Path) -> None:
            self.assertEqual(cli.main(["init"]), 0)
            self.assertEqual(
                Path("secrets/.gitignore").read_text(encoding="utf-8"),
                "*\n!.gitignore\n!secret.manifest.toml\n",
            )
            self.assertEqual(
                Path("secrets/secret.manifest.toml").read_text(encoding="utf-8"),
                "version = 1\n",
            )

        self.run_in_tempdir(scenario)

    def test_add_generated_writes_manifest_and_file(self):
        def scenario(_tmp: Path) -> None:
            self.assertEqual(cli.main(["init"]), 0)
            self.assertEqual(cli.main(["add", "db_password", "--generate", "--bytes", "16"]), 0)
            manifest = Path("secrets/secret.manifest.toml").read_text(encoding="utf-8")
            self.assertIn("[secrets.db_password]", manifest)
            self.assertIn('type = "generated"', manifest)
            self.assertIn("bytes = 16", manifest)
            self.assertTrue(Path("secrets/db_password").read_text(encoding="utf-8").strip())

        self.run_in_tempdir(scenario)

    def test_add_refuses_existing_file(self):
        def scenario(_tmp: Path) -> None:
            self.assertEqual(cli.main(["init"]), 0)
            Path("secrets/api_token").write_text("existing\n", encoding="utf-8")
            self.assertEqual(cli.main(["add", "api_token", "--manual"]), 1)
            self.assertEqual(Path("secrets/api_token").read_text(encoding="utf-8"), "existing\n")

        self.run_in_tempdir(scenario)

    def test_set_keeps_generated_type(self):
        def scenario(_tmp: Path) -> None:
            self.assertEqual(cli.main(["init"]), 0)
            self.assertEqual(cli.main(["add", "db_password", "--generate", "--bytes", "8"]), 0)
            with mock.patch("secretctl.cli.prompt_secret_value", return_value="manual-value"):
                self.assertEqual(cli.main(["set", "db_password"]), 0)
            self.assertEqual(Path("secrets/db_password").read_text(encoding="utf-8"), "manual-value\n")
            manifest = Path("secrets/secret.manifest.toml").read_text(encoding="utf-8")
            self.assertIn('type = "generated"', manifest)

        self.run_in_tempdir(scenario)

    def test_rotate_manual_fails_with_set_hint(self):
        def scenario(_tmp: Path) -> None:
            self.assertEqual(cli.main(["init"]), 0)
            self.assertEqual(cli.main(["add", "api_token", "--manual"]), 0)
            self.assertEqual(cli.main(["rotate", "api_token"]), 1)

        self.run_in_tempdir(scenario)

    def test_apply_creates_only_missing_files(self):
        def scenario(_tmp: Path) -> None:
            self.assertEqual(cli.main(["init"]), 0)
            self.assertEqual(cli.main(["add", "db_password", "--generate", "--bytes", "8"]), 0)
            self.assertEqual(cli.main(["add", "api_token", "--manual"]), 0)
            Path("secrets/db_password").unlink()
            Path("secrets/api_token").unlink()

            self.assertEqual(cli.main(["apply"]), 1)
            self.assertTrue(Path("secrets/db_password").read_text(encoding="utf-8").strip())
            self.assertEqual(Path("secrets/api_token").read_text(encoding="utf-8"), "")

            Path("secrets/api_token").write_text("keep\n", encoding="utf-8")
            original = Path("secrets/db_password").read_text(encoding="utf-8")
            self.assertEqual(cli.main(["apply"]), 0)
            self.assertEqual(Path("secrets/db_password").read_text(encoding="utf-8"), original)
            self.assertEqual(Path("secrets/api_token").read_text(encoding="utf-8"), "keep\n")

        self.run_in_tempdir(scenario)


if __name__ == "__main__":
    unittest.main()
