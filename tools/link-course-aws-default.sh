#!/usr/bin/env bash
set -euo pipefail

profile=${1:?AWS profile required}
region=${2:?AWS region required}
[ "$profile" != default ] || exit 0
[[ "$profile" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo 'invalid AWS profile name' >&2; exit 2; }

expected=$(aws --profile "$profile" --region "$region" sts get-caller-identity --query Arn --output text)

# Preserve the original files before changing the default profile. AWS gives
# static credentials precedence over a credential_process in some situations.
python3 - "${AWS_CONFIG_FILE:-$HOME/.aws/config}" "${AWS_SHARED_CREDENTIALS_FILE:-$HOME/.aws/credentials}" <<'PY'
import configparser
import os
import shutil
import sys
from pathlib import Path

config_path, credentials_path = map(Path, sys.argv[1:])
for path in (config_path, credentials_path):
    if not path.exists():
        continue
    parser = configparser.RawConfigParser()
    parser.read(path)
    if not parser.has_section('default'):
        continue
    keys = ('aws_access_key_id', 'aws_secret_access_key', 'aws_session_token',
            'aws_security_token', 'credential_process', 'source_profile',
            'role_arn', 'login_session', 'sso_session', 'sso_start_url',
            'sso_account_id', 'sso_role_name')
    if not any(parser.has_option('default', key) for key in keys):
        continue
    backup = path.with_name(path.name + '.before-course-default')
    if not backup.exists():
        shutil.copy2(path, backup)
        os.chmod(backup, 0o600)
    for key in keys:
        parser.remove_option('default', key)
    temporary = path.with_name(path.name + '.course-default.tmp')
    with temporary.open('w') as stream:
        parser.write(stream)
    os.chmod(temporary, os.stat(path).st_mode & 0o777)
    os.replace(temporary, path)
PY

aws configure set credential_process "aws configure export-credentials --profile $profile --format process" --profile default
aws configure set region "$region" --profile default
actual=$(aws --profile default --region "$region" sts get-caller-identity --query Arn --output text)
if [ "$actual" != "$expected" ]; then
  printf 'default AWS caller differs from %s: expected %s, got %s\n' "$profile" "$expected" "$actual" >&2
  exit 1
fi
printf 'AWS default credentials now follow profile %s (%s).\n' "$profile" "$actual"
