#!/usr/bin/env bash
set -Eeuo pipefail

# Show the exact owned-resource plan before replacing an existing course deployment.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RESTORE="$SCRIPT_DIR/restore-course-ec2.sh"
DELETE="$SCRIPT_DIR/delete-course-ec2.sh"
PROFILE=owasp-llm-cpu-lab
ARGS=("$@")

while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile)
      [ "$#" -ge 2 ] || { echo '--profile needs a value' >&2; exit 2; }
      PROFILE=$2
      shift 2
      ;;
    --knowledge-base-id)
      [ "$#" -ge 2 ] || { echo '--knowledge-base-id needs a value' >&2; exit 2; }
      shift 2
      ;;
    -h|--help)
      exec "$RESTORE" --help
      ;;
    *)
      printf 'unknown option: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

offer_cleanup() {
  echo 'Course resources remain. Review the exact cleanup plan:' >&2
  "$DELETE" --profile "$PROFILE" --delete-local-key --plan
  printf 'Delete the listed course EC2 resources and redeploy? Type DELETE to continue: ' >&2
  answer=""
  read -r answer || exit 3
  if [ "$answer" != DELETE ]; then
    echo 'Cleanup declined. Existing resources were preserved.' >&2
    exit 3
  fi
  "$DELETE" --profile "$PROFILE" --delete-local-key --yes
  echo 'Course cleanup completed. Starting one fresh deployment.'
  "$RESTORE" "${ARGS[@]}"
}

# The check is read-only and includes the local PEM. Errors other than a
# positive presence result stop deployment before any resource is changed.
if "$DELETE" --profile "$PROFILE" --delete-local-key --check; then
  :
else
  status=$?
  [ "$status" -eq 3 ] || exit "$status"
  offer_cleanup
  exit $?
fi

if "$RESTORE" "${ARGS[@]}"; then
  exit 0
else
  status=$?
fi
printf 'EC2 deployment failed (exit=%s). See the error above.\n' "$status" >&2
[ "$status" -eq 3 ] || exit "$status"
offer_cleanup
