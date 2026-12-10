#!/usr/bin/env bash
# Rebuild the shell variables needed after the initial Gateway deployment.
set -Eeuo pipefail
umask 077

STATE_DIR=
PROFILE=
while (($#)); do
  case "$1" in
    --state-dir) STATE_DIR=${2:?missing state directory}; shift 2 ;;
    --profile) PROFILE=${2:?missing profile}; shift 2 ;;
    -h|--help)
      echo 'Usage: prepare-agentcore-gateway-lab-env.sh --state-dir DIRECTORY [--profile PROFILE]'
      exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n $STATE_DIR ]] || { echo '--state-dir is required' >&2; exit 2; }
command -v jq >/dev/null || { echo 'jq is required' >&2; exit 1; }
STATE_DIR=$(cd -- "$STATE_DIR" && pwd -P)
for file in manifest.json engine.json gateway.json cross-gateway.json; do
  [[ -s $STATE_DIR/$file ]] || { echo "Missing $STATE_DIR/$file" >&2; exit 1; }
done
get() { jq -er "$2" "$STATE_DIR/$1"; }
LAB_ACCOUNT=$(get manifest.json '.account')
LAB_RUN=$(get manifest.json '.run')
[[ $LAB_ACCOUNT =~ ^[0-9]{12}$ && $LAB_RUN =~ ^[0-9]{10}$ ]] || {
  echo 'Invalid account or run in manifest.json' >&2; exit 1;
}
LAB_NAME=${PROFILE:-$(jq -r '.profile // "owasp-llm-cpu-lab"' "$STATE_DIR/manifest.json")}
REGION=$(get manifest.json '.region')
[[ $REGION == us-east-1 ]] || { echo 'Unexpected region in manifest.json' >&2; exit 1; }
ENGINE_ID=$(get engine.json '.policyEngineId')
ENGINE_ARN=$(get engine.json '.policyEngineArn')
GW_ID=$(get gateway.json '.gatewayId')
GW_ARN=$(get gateway.json '.gatewayArn')
GW_HOST=$(get gateway.json '.gatewayUrl | split("/")[2]')
CROSS_GW_ID=$(get cross-gateway.json '.gatewayId')
CROSS_GW_ARN=$(get cross-gateway.json '.gatewayArn')
CROSS_GW_HOST=$(get cross-gateway.json '.gatewayUrl | split("/")[2]')
TEAM_A_ROLE=$(get manifest.json '.teamARole')
TEAM_B_ROLE=$(get manifest.json '.teamBRole')
LAB_ADMIN_ARN=$(aws configure get login_session --profile "$LAB_NAME")
[[ $(aws --profile "$LAB_NAME" --region "$REGION" sts get-caller-identity --query Account --output text) == "$LAB_ACCOUNT" ]] || {
  echo 'Current AWS account differs from manifest.json' >&2; exit 1;
}
[[ $LAB_ADMIN_ARN == "arn:aws:iam::$LAB_ACCOUNT:user/"* ]] || {
  echo 'The AWS login profile does not have an IAM user login_session for this account' >&2; exit 1;
}
for id in "$ENGINE_ID"; do
  aws --profile "$LAB_NAME" --region "$REGION" bedrock-agentcore-control \
    get-policy-engine --policy-engine-id "$id" >/dev/null || {
      echo "Policy engine $id is no longer available" >&2; exit 1;
    }
done
for id in "$GW_ID" "$CROSS_GW_ID"; do
  aws --profile "$LAB_NAME" --region "$REGION" bedrock-agentcore-control \
    get-gateway --gateway-identifier "$id" >/dev/null || {
      echo "Gateway $id is no longer available" >&2; exit 1;
    }
done
REGIONAL_MODEL='LabRegional%2Famazon.nova-lite-v1%3A0'
CROSS_MODEL='LabCrossRegion%2Fus.amazon.nova-lite-v1%3A0'
REGIONAL_URL="https://$GW_HOST/inference/model/$REGIONAL_MODEL/invoke"
CROSS_REGION_URL="https://$CROSS_GW_HOST/inference/model/$CROSS_MODEL/invoke"
LAB_DIR=$STATE_DIR
GW_NAME="lab-ai-regional-$LAB_RUN"
CROSS_GW_NAME="lab-ai-cross-region-$LAB_RUN"
GW_ROLE="lab-ai-regional-exec-$LAB_RUN"
CROSS_GW_ROLE="lab-ai-cross-exec-$LAB_RUN"
TARGET_ID=$(get manifest.json '.regionalTargetId')
CROSS_TARGET_ID=$(get manifest.json '.crossRegionTargetId')

output=$STATE_DIR/continue-lab.sh
{
  echo '# Source this file in the WSL shell before continuing the Notion lab.'
  for name in LAB_DIR LAB_NAME LAB_ACCOUNT LAB_RUN LAB_ADMIN_ARN ENGINE_ID ENGINE_ARN \
    GW_ID GW_ARN GW_HOST GW_NAME GW_ROLE REGIONAL_MODEL REGIONAL_URL \
    CROSS_GW_ID CROSS_GW_ARN CROSS_GW_HOST CROSS_GW_NAME CROSS_GW_ROLE \
    CROSS_MODEL CROSS_REGION_URL TEAM_A_ROLE TEAM_B_ROLE TARGET_ID CROSS_TARGET_ID; do
    printf -v value '%s' "${!name}"
    printf 'export %s=%q\n' "$name" "$value"
  done
  printf 'cd -- %q\n' "$LAB_DIR"
} > "$output"
chmod 600 "$output"
printf 'Continue in this WSL terminal with: source %q\n' "$output"
