"""Offline consistency checks for the pinned build and the migration ledger."""
from collections import Counter
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "docs/migration"


class GatewayContract(unittest.TestCase):
    def setUp(self):
        self.inventory = json.loads((MIGRATION / "WURETA_HTTPS_INVENTORY.json").read_text())

    def test_feature_inventory(self):
        rows = self.inventory["features"]
        totals = self.inventory["totals"]
        self.assertEqual(len(rows), totals["discovered"])
        self.assertEqual(Counter(row["classification"] for row in rows), totals["by_classification"])
        self.assertEqual(len(set(row["id"] for row in rows)), len(rows))
        self.assertEqual(sum(row["status"] == "IMPLEMENTED" for row in rows), totals["migrated_or_active"])
        md = (MIGRATION / "WURETA_HTTPS_INVENTORY.md").read_text()
        matrix = (MIGRATION / "FEATURE_MATRIX.md").read_text()
        for row in rows:
            with self.subTest(feature=row["id"]):
                self.assertIn("#### `" + row["id"] + "`", md)
                self.assertIn("| `" + row["id"] + "`", matrix)
                if row["status"] == "IMPLEMENTED":
                    self.assertTrue((ROOT / row["nemo_module"]).is_file())
                for field in ("intended_behavior", "security_requirements", "improvements",
                              "dependencies", "remaining_limitations", "verification"):
                    self.assertTrue(row[field])

    def test_framework_pin(self):
        # Cargo's lockfile uses a single package block per resolved version.
        import re
        version = self.inventory["comfort_generation"]
        revision = self.inventory["comfort_revision"]
        self.assertRegex(version, r"^1\.7\.")
        self.assertRegex(revision, r"^[0-9a-f]{40}$")
        packages = (ROOT / "Cargo.lock").read_text().split("[[package]]")
        names = []
        for block in packages:
            match = re.search(r'^name = "([^"]+)"$', block, re.MULTILINE)
            if not match:
                continue
            name = match[1]
            self.assertNotIn(name, {"redb", "postgres", "tokio-postgres"})
            if name.startswith("comfort-") or name == "comfort":
                names.append(name)
                self.assertIn(f'version = "{version}"', block)
                self.assertIn(f'Comfort.git?rev={revision}#{revision}"', block)
        self.assertCountEqual(names, ["comfort-core", "comfort-security"])
