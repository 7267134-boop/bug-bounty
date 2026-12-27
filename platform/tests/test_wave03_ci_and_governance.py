"""Wave 03 CI/CD, CodeQL, Dependabot, and security-governance verification tests."""

from __future__ import annotations

import ast
import pathlib
import unittest
import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PLATFORM_ROOT = REPO_ROOT / "platform"


class TestWave03CiAndGovernance(unittest.TestCase):
    """Validates GitHub Actions workflows, CodeQL, Dependabot, SECURITY.md, and code invariants."""

    def test_ci_workflow_valid_least_privilege_and_runs_all_suites(self):
        ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        self.assertTrue(ci_path.is_file(), "Missing .github/workflows/ci.yml")
        doc = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
        self.assertIsInstance(doc, dict)

        # Least-privilege top-level permissions
        perms = doc.get("permissions")
        self.assertEqual(perms, {"contents": "read"})

        # Concurrency guard present
        self.assertIn("concurrency", doc)
        self.assertTrue(doc["concurrency"].get("cancel-in-progress"))

        jobs = doc.get("jobs") or {}
        self.assertIn("unit-and-live-tests", jobs)
        self.assertIn("security-static-checks", jobs)

        raw = ci_path.read_text(encoding="utf-8")
        for suite in (
            "tests/test_wave01_p0_security.py",
            "tests/test_wave02_p1_hardening.py",
            "tests/test_live_vm_integration.py",
            "tests/test_wave03_ci_and_governance.py",
        ):
            self.assertIn(suite, raw)
        self.assertNotIn("write-all", raw)

    def test_codeql_workflow_covers_python_and_actions_with_scoped_permissions(self):
        cq_path = REPO_ROOT / ".github" / "workflows" / "codeql.yml"
        self.assertTrue(cq_path.is_file(), "Missing .github/workflows/codeql.yml")
        doc = yaml.safe_load(cq_path.read_text(encoding="utf-8"))
        perms = doc.get("permissions") or {}
        self.assertEqual(perms.get("contents"), "read")
        self.assertEqual(perms.get("actions"), "read")
        self.assertEqual(perms.get("security-events"), "write")
        self.assertNotIn("write-all", cq_path.read_text(encoding="utf-8"))

        langs = doc["jobs"]["analyze"]["strategy"]["matrix"]["language"]
        self.assertIn("python", langs)
        self.assertIn("actions", langs)

    def test_dependabot_covers_pip_docker_and_github_actions(self):
        dep_path = REPO_ROOT / ".github" / "dependabot.yml"
        self.assertTrue(dep_path.is_file(), "Missing .github/dependabot.yml")
        doc = yaml.safe_load(dep_path.read_text(encoding="utf-8"))
        self.assertEqual(doc.get("version"), 2)
        ecosystems = {u["package-ecosystem"] for u in doc.get("updates") or []}
        self.assertTrue({"pip", "docker", "github-actions"}.issubset(ecosystems))

    def test_security_md_exists_and_documents_private_reporting_and_ethical_scope(self):
        sec_path = REPO_ROOT / "SECURITY.md"
        self.assertTrue(sec_path.is_file(), "Missing SECURITY.md")
        text = sec_path.read_text(encoding="utf-8")
        self.assertIn("Private Vulnerability Reporting", text)
        self.assertIn("authorized-only", text.lower())

    def test_zero_shell_true_invariant_across_all_platform_python(self):
        violations = []
        for py_file in PLATFORM_ROOT.rglob("*.py"):
            if "tests" in py_file.parts:
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8-sig"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if (
                            kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                        ):
                            violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}")
        self.assertEqual(violations, [], f"Forbidden shell=True calls found: {violations}")


if __name__ == "__main__":
    unittest.main()
