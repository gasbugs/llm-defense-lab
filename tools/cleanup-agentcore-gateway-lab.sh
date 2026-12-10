#!/usr/bin/env bash
set -Eeuo pipefail

PROFILE=owasp-llm-cpu-lab
REGION=us-east-1
APPLY=false
while (($#)); do
  case "$1" in
    --profile) PROFILE=${2:?missing profile}; shift 2 ;;
    --yes) APPLY=true; shift ;;
    -h|--help)
      echo 'Usage: cleanup-agentcore-gateway-lab.sh [--profile PROFILE] [--yes]'
      echo 'Lists matching lab resources; --yes deletes them in dependency order.'
      exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done
for tool in aws jq; do command -v "$tool" >/dev/null || exit 1; done
export AWS_PAGER=''
AWS=(aws --profile "$PROFILE" --region "$REGION")
account=$("${AWS[@]}" sts get-caller-identity --query Account --output text)
[[ $account =~ ^[0-9]{12}$ ]] || { echo 'Invalid AWS account' >&2; exit 1; }
ctl() { "${AWS[@]}" bedrock-agentcore-control "$@"; }

gateway_json=$(ctl list-gateways --output json)
engine_json=$(ctl list-policy-engines --output json)
role_json=$("${AWS[@]}" iam list-roles --output json)
mapfile -t gateways < <(jq -r '.items[] | select(.name | test("^lab-ai-(regional|cross-region)-[0-9]{10}$")) | [.gatewayId,.name] | @tsv' <<< "$gateway_json")
mapfile -t engines < <(jq -r '.policyEngines[] | select(.name | test("^lab_ai_gateway_[0-9]{10}$")) | [.policyEngineId,.name,.policyEngineArn] | @tsv' <<< "$engine_json")
mapfile -t roles < <(jq -r '.Roles[] | select(.RoleName | test("^lab-ai-(regional-exec|cross-exec|team-a|team-b)-[0-9]{10}$")) | .RoleName' <<< "$role_json")
printf 'Account %s, region %s, profile %s\n' "$account" "$REGION" "$PROFILE"
printf 'Gateways: %s; policy engines: %s; IAM roles: %s\n' "${#gateways[@]}" "${#engines[@]}" "${#roles[@]}"
printf 'Gateway: %s\n' "${gateways[@]:-none}"
printf 'Engine: %s\n' "${engines[@]:-none}"
printf 'Role: %s\n' "${roles[@]:-none}"
if [ "$APPLY" != true ]; then
  echo 'Preview only. Run again with --yes to delete these resources.'
  exit 0
fi

wait_missing() {
  local attempt error
  for attempt in {1..30}; do
    if error=$(ctl "$@" 2>&1); then sleep 5; continue; fi
    if [[ $error == *ResourceNotFoundException* ]]; then return 0; fi
    printf '%s\n' "$error" >&2; return 1
  done
  echo "Timed out waiting for deletion: $*" >&2
  return 1
}
delete_if_present() {
  local error
  if error=$("$@" 2>&1); then return 0; fi
  case "$error" in
    *ResourceNotFoundException*|*NoSuchEntity*) return 0 ;;
    *) printf '%s\n' "$error" >&2; return 1 ;;
  esac
}

for row in "${gateways[@]}"; do
  IFS=$'\t' read -r id name <<< "$row"
  echo "Deleting Gateway $name ($id)"
  limit_json=$(ctl list-gateway-rate-limits --gateway-identifier "$id" --output json)
  mapfile -t limits < <(jq -r '.rateLimits[].rateLimitId' <<< "$limit_json")
  for limit in "${limits[@]}"; do
    delete_if_present ctl delete-gateway-rate-limit --gateway-identifier "$id" --rate-limit-id "$limit"
    wait_missing get-gateway-rate-limit --gateway-identifier "$id" --rate-limit-id "$limit"
  done
  target_json=$(ctl list-gateway-targets --gateway-identifier "$id" --output json)
  mapfile -t targets < <(jq -r '.items[].targetId' <<< "$target_json")
  for target in "${targets[@]}"; do
    delete_if_present ctl delete-gateway-target --gateway-identifier "$id" --target-id "$target"
    wait_missing get-gateway-target --gateway-identifier "$id" --target-id "$target"
  done
  delete_if_present ctl delete-gateway --gateway-identifier "$id"
  wait_missing get-gateway --gateway-identifier "$id"
done

for row in "${engines[@]}"; do
  IFS=$'\t' read -r id name arn <<< "$row"
  echo "Deleting policy engine $name ($id)"
  current_gateways=$(ctl list-gateways --output json)
  while IFS= read -r gateway_id; do
    [ -n "$gateway_id" ] || continue
    attached_arn=$(ctl get-gateway --gateway-identifier "$gateway_id" --query 'policyEngineConfiguration.arn' --output text)
    if [ "$attached_arn" = "$arn" ]; then
      echo "Policy engine $name is still attached to Gateway $gateway_id" >&2
      exit 1
    fi
  done < <(jq -r '.items[].gatewayId' <<< "$current_gateways")
  policy_json=$(ctl list-policies --policy-engine-id "$id" --output json)
  mapfile -t policies < <(jq -r '.policies[].policyId' <<< "$policy_json")
  for policy in "${policies[@]}"; do
    delete_if_present ctl delete-policy --policy-engine-id "$id" --policy-id "$policy"
    ctl wait policy-deleted --policy-engine-id "$id" --policy-id "$policy"
  done
  delete_if_present ctl delete-policy-engine --policy-engine-id "$id"
  ctl wait policy-engine-deleted --policy-engine-id "$id"
done

for role in "${roles[@]}"; do
  echo "Deleting IAM role $role"
  inline_json=$("${AWS[@]}" iam list-role-policies --role-name "$role" --output json)
  mapfile -t inline < <(jq -r '.PolicyNames[]' <<< "$inline_json")
  for policy in "${inline[@]}"; do
    delete_if_present "${AWS[@]}" iam delete-role-policy --role-name "$role" --policy-name "$policy"
  done
  attached_json=$("${AWS[@]}" iam list-attached-role-policies --role-name "$role" --output json)
  mapfile -t attached < <(jq -r '.AttachedPolicies[].PolicyArn' <<< "$attached_json")
  for arn in "${attached[@]}"; do
    delete_if_present "${AWS[@]}" iam detach-role-policy --role-name "$role" --policy-arn "$arn"
  done
  delete_if_present "${AWS[@]}" iam delete-role --role-name "$role"
done
echo 'AgentCore Gateway lab cleanup complete.'
