"""Regression checks for the idempotent course EC2 recovery contract."""

from pathlib import Path
import os
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RESTORE = (ROOT / "tools/restore-course-ec2.sh").read_text()
DELETE = (ROOT / "tools/delete-course-ec2.sh").read_text()
DEPLOY = (ROOT / "tools/deploy-course-ec2.sh").read_text()


class CourseEc2RecoveryTests(unittest.TestCase):
    def test_module08_preparation_actions_are_granted(self):
        required = {
            "s3:CreateBucket",
            "s3:PutBucketPublicAccessBlock",
            "s3:PutObject",
            "s3vectors:CreateVectorBucket",
            "s3vectors:CreateIndex",
            "iam:CreateRole",
            "iam:PutRolePolicy",
            "iam:UpdateAssumeRolePolicy",
            "iam:PassRole",
            "bedrock:ListKnowledgeBases",
            "bedrock:CreateKnowledgeBase",
            "bedrock:GetKnowledgeBase",
            "bedrock:CreateDataSource",
            "bedrock:StartIngestionJob",
            "bedrock:GetIngestionJob",
            "bedrock:Retrieve",
        }
        for action in required:
            self.assertIn(f'"{action}"', RESTORE)

    def test_permissions_are_scoped_to_module08_resources(self):
        self.assertIn("MODULE08_PREFIX=owasp-llm-module08", RESTORE)
        self.assertIn('"iam:PassedToService": "bedrock.amazonaws.com"', RESTORE)
        self.assertIn('"aws:RequestTag/Project": "llm-defense-lab"', RESTORE)
        self.assertIn('"aws:RequestTag/Module": "08"', RESTORE)

    def test_existing_key_and_instance_are_preserved(self):
        self.assertIn("describe-key-pairs --key-names", RESTORE)
        self.assertIn("describe-instances", RESTORE)
        self.assertNotIn("delete-key-pair", RESTORE)
        self.assertNotIn("terminate-instances", RESTORE)

    def test_existing_instance_profile_is_not_replaced(self):
        self.assertIn("associate-iam-instance-profile", RESTORE)
        self.assertNotIn("replace-iam-instance-profile-association", RESTORE)
        self.assertIn("preserving the current profile; no replacement was attempted", RESTORE)

    def test_cleanup_knows_the_new_inline_policy(self):
        self.assertIn("OwaspLabKnowledgePreparation", DELETE)

    def test_conflict_flow_requires_explicit_delete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            deploy = root / "deploy-course-ec2.sh"
            deploy.write_text(DEPLOY)
            deploy.chmod(0o755)
            restore = root / "restore-course-ec2.sh"
            restore.write_text('''#!/bin/sh
count_file="$TEST_ROOT/count"
count=0
[ ! -f "$count_file" ] || count=$(cat "$count_file")
count=$((count + 1))
echo "$count" > "$count_file"
echo "restore error visible" >&2
[ "$count" -gt 1 ] || exit "$RESTORE_STATUS"
exit 0
''')
            restore.chmod(0o755)
            delete = root / "delete-course-ec2.sh"
            delete.write_text('''#!/bin/sh
echo "$*" >> "$TEST_ROOT/delete-calls"
''')
            delete.chmod(0o755)
            env = {**os.environ, "TEST_ROOT": directory, "RESTORE_STATUS": "3"}

            declined = subprocess.run(
                [str(deploy), "--profile", "test-profile"], input="no\n",
                text=True, capture_output=True, env=env, check=False,
            )
            self.assertEqual(declined.returncode, 3)
            self.assertIn("restore error visible", declined.stderr)
            self.assertIn("--plan", (root / "delete-calls").read_text())
            self.assertIn("--preserve-key-pair", (root / "delete-calls").read_text())
            self.assertNotIn("--yes", (root / "delete-calls").read_text())

            (root / "count").unlink()
            (root / "delete-calls").unlink()
            accepted = subprocess.run(
                [str(deploy), "--profile", "test-profile"], input="DELETE\n",
                text=True, capture_output=True, env=env, check=False,
            )
            self.assertEqual(accepted.returncode, 0)
            self.assertIn("--plan", (root / "delete-calls").read_text())
            self.assertIn("--yes", (root / "delete-calls").read_text())
            self.assertEqual((root / "count").read_text().strip(), "2")

    def test_non_conflict_error_never_offers_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            deploy = root / "deploy-course-ec2.sh"
            deploy.write_text(DEPLOY)
            deploy.chmod(0o755)
            restore = root / "restore-course-ec2.sh"
            restore.write_text('#!/bin/sh\necho "AWS denied" >&2\nexit 1\n')
            restore.chmod(0o755)
            delete = root / "delete-course-ec2.sh"
            delete.write_text('#!/bin/sh\necho deleted > "$TEST_ROOT/deleted"\n')
            delete.chmod(0o755)
            result = subprocess.run(
                [str(deploy)], input="DELETE\n", text=True, capture_output=True,
                env={**os.environ, "TEST_ROOT": directory}, check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("AWS denied", result.stderr)
            self.assertFalse((root / "deleted").exists())


if __name__ == "__main__":
    unittest.main()
