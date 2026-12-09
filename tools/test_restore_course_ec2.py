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

    def test_existing_resources_require_explicit_delete_before_restore(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            deploy = root / "deploy-course-ec2.sh"
            deploy.write_text(DEPLOY)
            deploy.chmod(0o755)
            restore = root / "restore-course-ec2.sh"
            restore.write_text('''#!/bin/sh
echo called >> "$TEST_ROOT/restore-calls"
exit 0
''')
            restore.chmod(0o755)
            delete = root / "delete-course-ec2.sh"
            delete.write_text('''#!/bin/sh
echo "$*" >> "$TEST_ROOT/delete-calls"
case " $* " in *' --check '*) exit 3 ;; esac
''')
            delete.chmod(0o755)
            env = {**os.environ, "TEST_ROOT": directory}

            declined = subprocess.run(
                [str(deploy), "--profile", "test-profile"], input="no\n",
                text=True, capture_output=True, env=env, check=False,
            )
            self.assertEqual(declined.returncode, 3)
            self.assertFalse((root / "restore-calls").exists())
            self.assertIn("--plan", (root / "delete-calls").read_text())
            self.assertIn("--delete-local-key", (root / "delete-calls").read_text())
            self.assertNotIn("--yes", (root / "delete-calls").read_text())

            (root / "delete-calls").unlink()
            accepted = subprocess.run(
                [str(deploy), "--profile", "test-profile"], input="DELETE\n",
                text=True, capture_output=True, env=env, check=False,
            )
            self.assertEqual(accepted.returncode, 0)
            self.assertIn("--plan", (root / "delete-calls").read_text())
            self.assertIn("--yes", (root / "delete-calls").read_text())
            self.assertEqual((root / "restore-calls").read_text().splitlines(), ["called"])

    def test_no_existing_resources_deploys_without_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in {
                "deploy-course-ec2.sh": DEPLOY,
                "restore-course-ec2.sh": "#!/bin/sh\necho restored > \"$TEST_ROOT/restored\"\n",
                "delete-course-ec2.sh": '''#!/bin/sh
echo "$*" >> "$TEST_ROOT/delete-calls"
exit 0
''',
            }.items():
                path = root / name
                path.write_text(content)
                path.chmod(0o755)
            result = subprocess.run(
                [str(root / "deploy-course-ec2.sh")], text=True,
                capture_output=True, env={**os.environ, "TEST_ROOT": directory},
                check=False,
            )
            self.assertEqual(result.returncode, 0)
            self.assertTrue((root / "restored").exists())
            self.assertEqual((root / "delete-calls").read_text().splitlines(),
                             ["--profile owasp-llm-cpu-lab --delete-local-key --check"])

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
            delete.write_text('''#!/bin/sh
case " $* " in *' --check '*) exit 0 ;; esac
echo deleted > "$TEST_ROOT/deleted"
''')
            delete.chmod(0o755)
            result = subprocess.run(
                [str(deploy)], input="DELETE\n", text=True, capture_output=True,
                env={**os.environ, "TEST_ROOT": directory}, check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("AWS denied", result.stderr)
            self.assertFalse((root / "deleted").exists())

    def test_delete_script_logs_in_and_detects_stale_local_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            delete = root / "delete-course-ec2.sh"
            delete.write_text(DELETE)
            delete.chmod(0o755)
            helper = root / "link-course-aws-default.sh"
            helper.write_text((ROOT / "tools/link-course-aws-default.sh").read_text())
            helper.chmod(0o755)
            aws = root / "aws"
            aws.write_text('''#!/bin/sh
echo "$*" >> "$TEST_ROOT/aws-calls"
if [ "$1" = login ]; then touch "$TEST_ROOT/logged-in"; exit 0; fi
case " $* " in
  *' sts get-caller-identity '*)
    [ -f "$TEST_ROOT/logged-in" ] || exit 1
    case " $* " in *' --query Account '*) echo 123456789012 ;; *) echo 'arn:aws:iam::123456789012:user/test' ;; esac ;;
  *' configure set '*) exit 0 ;;
  *' ec2 describe-key-pairs --key-names '*) echo InvalidKeyPair.NotFound >&2; exit 1 ;;
  *' iam get-role '*) echo NoSuchEntity >&2; exit 1 ;;
  *' iam get-instance-profile '*) echo NoSuchEntity >&2; exit 1 ;;
  *' ec2 describe-key-pairs '*) echo None ;;
  *' ec2 describe-instances '*) echo None ;;
  *' ec2 describe-vpcs '*) echo None ;;
  *) echo "unexpected AWS call: $*" >&2; exit 1 ;;
esac
''')
            aws.chmod(0o755)
            key = root / "course.pem"
            key.write_text("stale local key")
            env = {**os.environ, "TEST_ROOT": directory,
                   "PATH": f"{directory}:{os.environ['PATH']}",
                   "KEY_FILE": str(key),
                   "AWS_CONFIG_FILE": str(root / 'config'),
                   "AWS_SHARED_CREDENTIALS_FILE": str(root / 'credentials')}
            result = subprocess.run(
                [str(delete), "--profile", "test-profile", "--delete-local-key", "--check"],
                text=True, capture_output=True, env=env, check=False,
            )
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertTrue(key.exists())
            self.assertIn("login --profile test-profile --region us-east-1\n",
                          (root / "aws-calls").read_text())
            self.assertNotIn("--remote", (root / "aws-calls").read_text())
            cleaned = subprocess.run(
                [str(delete), "--profile", "test-profile", "--delete-local-key", "--yes"],
                text=True, capture_output=True, env=env, check=False,
            )
            self.assertEqual(cleaned.returncode, 0, cleaned.stderr)
            self.assertFalse(key.exists())


if __name__ == "__main__":
    unittest.main()
