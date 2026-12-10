#!/usr/bin/env bash
# Create the initial AgentCore Gateway lab resources from the 2026-12-09 Notion lesson.
set -Eeuo pipefail
umask 077
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)

REGION=us-east-1
PROFILE=owasp-llm-cpu-lab
STATE_DIR=
RESUME=false

usage() {
  cat <<'EOF'
Usage: setup-agentcore-gateway-lab.sh [--profile PROFILE] [--state-dir DIRECTORY] [--resume]

Creates one policy engine, two IAM-authenticated Gateways and inference targets,
four IAM roles, and three initial Cedar policies. Stops after all three policies
are ACTIVE. Does not alter existing policies, create rate limits, or invoke models.
Requires AWS CLI v2, jq, and an authenticated AWS login profile whose
login_session is the original IAM user ARN. Run from WSL, not the course EC2.

Outputs are saved outside the repository by default under
~/.local/state/ldl-agentcore-gateway/ACCOUNT/RUN_ID/.
--resume uses the single saved run for the current AWS account, or the run
specified with --state-dir. It does not create AWS resources.
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
while (($#)); do
  case "$1" in
    --profile) (($# >= 2)) || die '--profile requires a value'; PROFILE=$2; shift 2 ;;
    --state-dir) (($# >= 2)) || die '--state-dir requires a value'; STATE_DIR=$2; shift 2 ;;
    --resume) RESUME=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done
for tool in aws jq; do command -v "$tool" >/dev/null || die "missing command: $tool"; done
[[ $(aws --version 2>&1) == aws-cli/2.* ]] || die 'AWS CLI v2 is required'
export AWS_PAGER=''
AWS=(aws --profile "$PROFILE" --region "$REGION")
account=$("${AWS[@]}" sts get-caller-identity --query Account --output text) ||
  die "AWS profile $PROFILE needs login; run aws login --profile $PROFILE --region $REGION"
[[ $account =~ ^[0-9]{12}$ ]] || die 'invalid account ID from STS'
admin_arn=$(aws configure get login_session --profile "$PROFILE" || true)
[[ $admin_arn == "arn:aws:iam::$account:user/"* ]] ||
  die "profile login_session must be an IAM user ARN in account $account"

if [[ $RESUME == true ]]; then
  if [[ -z $STATE_DIR ]]; then
    state_root="${XDG_STATE_HOME:-$HOME/.local/state}/ldl-agentcore-gateway/$account"
    shopt -s nullglob
    manifests=("$state_root"/*/manifest.json)
    shopt -u nullglob
    ((${#manifests[@]} == 1)) ||
      die "found ${#manifests[@]} saved runs; specify the intended run with --state-dir"
    STATE_DIR=$(dirname -- "${manifests[0]}")
  fi
  "$SCRIPT_DIR/prepare-agentcore-gateway-lab-env.sh" --state-dir "$STATE_DIR" --profile "$PROFILE"
  exit 0
fi

run_id=$(date -u +%m%d%H%M%S)
if [[ -z $STATE_DIR ]]; then
  STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/ldl-agentcore-gateway/$account/$run_id"
fi
if [[ -e $STATE_DIR ]]; then
  [[ -s $STATE_DIR/manifest.json ]] || die "state directory already exists without a complete manifest: $STATE_DIR"
  "$SCRIPT_DIR/prepare-agentcore-gateway-lab-env.sh" --state-dir "$STATE_DIR" --profile "$PROFILE"
  exit 0
fi
mkdir -p -- "$STATE_DIR"
STATE_DIR=$(cd -- "$STATE_DIR" && pwd -P)
cd "$STATE_DIR"
printf 'account=%s region=%s profile=%s run=%s state=%s\n' "$account" "$REGION" "$PROFILE" "$run_id" "$STATE_DIR"

gw_name="lab-ai-regional-$run_id"
cross_name="lab-ai-cross-region-$run_id"
gw_role="lab-ai-regional-exec-$run_id"
cross_role="lab-ai-cross-exec-$run_id"
team_a_role="lab-ai-team-a-$run_id"
team_b_role="lab-ai-team-b-$run_id"
engine_name="lab_ai_gateway_$run_id"
ctl() { "${AWS[@]}" bedrock-agentcore-control "$@"; }
wait_status() {
  local label=$1 want=$2 query=$3; shift 3
  local status
  for ((attempt=1; attempt<=60; attempt++)); do
    status=$(ctl "$@" --query "$query" --output text) || die "$label status lookup failed"
    [[ $status == "$want" ]] && return 0
    case "$status" in
      CREATE_FAILED|UPDATE_FAILED|FAILED|DELETE_FAILED|SYNCHRONIZE_UNSUCCESSFUL)
        die "$label entered $status" ;;
    esac
    sleep 5
  done
  die "$label did not become $want within five minutes (last status: $status)"
}

printf '1/5 Create policy engine\n'
ctl create-policy-engine --name "$engine_name" > engine.json
engine_id=$(jq -er '.policyEngineId' engine.json)
engine_arn=$(jq -er '.policyEngineArn' engine.json)
wait_status 'policy engine' ACTIVE status get-policy-engine --policy-engine-id "$engine_id"

printf '2/5 Create Gateway execution roles\n'
jq -n --arg account "$account" --arg source "arn:aws:bedrock-agentcore:$REGION:$account:gateway/$gw_name-*" '
  {Version:"2012-10-17",Statement:[{Effect:"Allow",Principal:{Service:"bedrock-agentcore.amazonaws.com"},Action:"sts:AssumeRole",Condition:{StringEquals:{"aws:SourceAccount":$account},ArnLike:{"aws:SourceArn":$source}}}]}' > gateway-trust.json
jq --arg source "arn:aws:bedrock-agentcore:$REGION:$account:gateway/$cross_name-*" '
  .Statement[0].Condition.ArnLike["aws:SourceArn"]=$source' gateway-trust.json > cross-gateway-trust.json
jq -n --arg account "$account" --arg engine "$engine_arn" --arg gateway "arn:aws:bedrock-agentcore:$REGION:$account:gateway/$cross_name-*" '
  {Version:"2012-10-17",Statement:[
    {Effect:"Allow",Action:"bedrock:InvokeModel",Resource:[
      ("arn:aws:bedrock:us-east-1:"+$account+":inference-profile/us.amazon.nova-lite-v1:0"),
      "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-lite-v1:0",
      "arn:aws:bedrock:us-east-2::foundation-model/amazon.nova-lite-v1:0",
      "arn:aws:bedrock:us-west-2::foundation-model/amazon.nova-lite-v1:0"]},
    {Effect:"Allow",Action:["bedrock:ListFoundationModels","bedrock:ListInferenceProfiles","bedrock:ListProvisionedModelThroughputs","bedrock:ListCustomModelDeployments","bedrock:ListImportedModels","bedrock:ListMarketplaceModelEndpoints","bedrock:ListPromptRouters"],Resource:"*"},
    {Effect:"Allow",Action:"bedrock-agentcore:GetPolicyEngine",Resource:$engine},
    {Effect:"Allow",Action:["bedrock-agentcore:AuthorizeAction","bedrock-agentcore:PartiallyAuthorizeActions"],Resource:[$engine,$gateway]}
  ]}' > cross-gateway-access.json
jq --arg gateway "arn:aws:bedrock-agentcore:$REGION:$account:gateway/$gw_name-*" '
  .Statement[0].Resource=["arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-lite-v1:0"] |
  .Statement[3].Resource[1]=$gateway' cross-gateway-access.json > gateway-access.json

gw_role_arn=$("${AWS[@]}" iam create-role --role-name "$gw_role" \
  --assume-role-policy-document file://gateway-trust.json --query Role.Arn --output text)
"${AWS[@]}" iam put-role-policy --role-name "$gw_role" --policy-name LabGatewayAccess \
  --policy-document file://gateway-access.json
cross_role_arn=$("${AWS[@]}" iam create-role --role-name "$cross_role" \
  --assume-role-policy-document file://cross-gateway-trust.json --query Role.Arn --output text)
"${AWS[@]}" iam put-role-policy --role-name "$cross_role" --policy-name LabGatewayAccess \
  --policy-document file://cross-gateway-access.json
sleep 12

printf '3/5 Create Gateways and inference targets\n'
ctl create-gateway --name "$gw_name" --role-arn "$gw_role_arn" \
  --protocol-type MCP --authorizer-type AWS_IAM \
  --policy-engine-configuration "arn=$engine_arn,mode=ENFORCE" > gateway.json
gw_id=$(jq -er '.gatewayId' gateway.json)
gw_arn=$(jq -er '.gatewayArn' gateway.json)
ctl create-gateway --name "$cross_name" --role-arn "$cross_role_arn" \
  --protocol-type MCP --authorizer-type AWS_IAM \
  --policy-engine-configuration "arn=$engine_arn,mode=ENFORCE" > cross-gateway.json
cross_id=$(jq -er '.gatewayId' cross-gateway.json)
cross_arn=$(jq -er '.gatewayArn' cross-gateway.json)
wait_status 'regional Gateway' READY status get-gateway --gateway-identifier "$gw_id"
wait_status 'cross-region Gateway' READY status get-gateway --gateway-identifier "$cross_id"
for id in "$gw_id" "$cross_id"; do
  mode=$(ctl get-gateway --gateway-identifier "$id" --query 'policyEngineConfiguration.mode' --output text)
  [[ $mode == ENFORCE ]] || die "Gateway $id policy mode is $mode, expected ENFORCE"
done
jq -n --arg model 'amazon.nova-lite-v1:0' '
  {inference:{provider:{endpoint:"https://bedrock-runtime.us-east-1.amazonaws.com",operations:[{path:"/model/{model}/invoke",models:[{model:$model}]}]}}}' > regional-target.json
jq --arg model 'us.amazon.nova-lite-v1:0' \
  '.inference.provider.operations[0].models[0].model=$model' \
  regional-target.json > cross-region-target.json
ctl create-gateway-target --gateway-identifier "$gw_id" --name LabRegional \
  --target-configuration file://regional-target.json \
  --credential-provider-configurations '[{"credentialProviderType":"GATEWAY_IAM_ROLE"}]' > target.json
target_id=$(jq -er '.targetId' target.json)
ctl create-gateway-target --gateway-identifier "$cross_id" --name LabCrossRegion \
  --target-configuration file://cross-region-target.json \
  --credential-provider-configurations '[{"credentialProviderType":"GATEWAY_IAM_ROLE"}]' > cross-target.json
cross_target_id=$(jq -er '.targetId' cross-target.json)
wait_status 'regional target' READY status get-gateway-target --gateway-identifier "$gw_id" --target-id "$target_id"
wait_status 'cross-region target' READY status get-gateway-target --gateway-identifier "$cross_id" --target-id "$cross_target_id"

printf '4/5 Create team roles and initial Cedar policies\n'
jq -n --arg admin "$admin_arn" '
  {Version:"2012-10-17",Statement:[{Effect:"Allow",Principal:{AWS:$admin},Action:"sts:AssumeRole"}]}' > team-trust.json
jq -n --arg gateway "$gw_arn" '
  {Version:"2012-10-17",Statement:[{Effect:"Allow",Action:"bedrock-agentcore:InvokeGateway",Resource:$gateway}]}' > team-access.json
jq --arg cross "$cross_arn" '.Statement[0].Resource=[.Statement[0].Resource,$cross]' \
  team-access.json > team-b-access.json
"${AWS[@]}" iam create-role --role-name "$team_a_role" \
  --assume-role-policy-document file://team-trust.json > team-a-role.json
"${AWS[@]}" iam put-role-policy --role-name "$team_a_role" --policy-name LabInvokeGateway \
  --policy-document file://team-access.json
"${AWS[@]}" iam create-role --role-name "$team_b_role" \
  --assume-role-policy-document file://team-trust.json > team-b-role.json
"${AWS[@]}" iam put-role-policy --role-name "$team_b_role" --policy-name LabInvokeGateway \
  --policy-document file://team-b-access.json

cat > team-a.cedar <<EOF
permit(
  principal == AgentCore::IamEntity::"arn:aws:sts::$account:assumed-role/$team_a_role",
  action == AgentCore::Action::"LabRegional___POST:/model/{model}/invoke",
  resource == AgentCore::Gateway::"$gw_arn"
);
EOF
cat > team-b.cedar <<EOF
permit(
  principal == AgentCore::IamEntity::"arn:aws:sts::$account:assumed-role/$team_b_role",
  action == AgentCore::Action::"LabRegional___POST:/model/{model}/invoke",
  resource == AgentCore::Gateway::"$gw_arn"
);
EOF
cat > team-b-cross.cedar <<EOF
permit(
  principal == AgentCore::IamEntity::"arn:aws:sts::$account:assumed-role/$team_b_role",
  action == AgentCore::Action::"LabCrossRegion___POST:/model/{model}/invoke",
  resource == AgentCore::Gateway::"$cross_arn"
);
EOF
jq -n --rawfile statement team-a.cedar '{cedar:{statement:$statement}}' > team-a-definition.json
jq -n --rawfile statement team-b.cedar '{cedar:{statement:$statement}}' > team-b-definition.json
jq -n --rawfile statement team-b-cross.cedar '{cedar:{statement:$statement}}' > team-b-cross-definition.json
ctl create-policy --policy-engine-id "$engine_id" --name "allow_team_a_$run_id" \
  --validation-mode FAIL_ON_ANY_FINDINGS --definition file://team-a-definition.json > team-a-policy.json
ctl create-policy --policy-engine-id "$engine_id" --name "allow_team_b_$run_id" \
  --validation-mode FAIL_ON_ANY_FINDINGS --definition file://team-b-definition.json > team-b-policy.json
ctl create-policy --policy-engine-id "$engine_id" --name "allow_team_b_cross_$run_id" \
  --validation-mode FAIL_ON_ANY_FINDINGS --definition file://team-b-cross-definition.json > team-b-cross-policy.json

printf '5/5 Verify initial policies are ACTIVE\n'
for file in team-a-policy.json team-b-policy.json team-b-cross-policy.json; do
  policy_id=$(jq -er '.policyId' "$file")
  wait_status "$file" ACTIVE status get-policy --policy-engine-id "$engine_id" --policy-id "$policy_id"
done
jq -n --arg account "$account" --arg region "$REGION" --arg run "$run_id" \
  --arg profile "$PROFILE" \
  --arg engine "$engine_id" --arg regionalGateway "$gw_id" --arg crossGateway "$cross_id" \
  --arg regionalTarget "$target_id" --arg crossTarget "$cross_target_id" \
  --arg teamA "$team_a_role" --arg teamB "$team_b_role" \
  '{account:$account,region:$region,run:$run,profile:$profile,policyEngineId:$engine,
    regionalGatewayId:$regionalGateway,crossRegionGatewayId:$crossGateway,
    regionalTargetId:$regionalTarget,crossRegionTargetId:$crossTarget,
    teamARole:$teamA,teamBRole:$teamB}' > manifest.json
"$SCRIPT_DIR/prepare-agentcore-gateway-lab-env.sh" \
  --state-dir "$STATE_DIR" --profile "$PROFILE"
printf 'Initial resources ready. State: %s\n' "$STATE_DIR"
printf 'Next: learners perform policy changes and request tests from the Notion lesson.\n'
