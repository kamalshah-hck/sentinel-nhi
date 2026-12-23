#!/usr/bin/env bash
# Wrapper so optional scheduler arguments come from the env file
# (/etc/sentinel-nhi/scheduler.env, loaded by systemd) instead of
# being baked into the unit or Terraform state.
set -euo pipefail

args=(
  --profile none
  --interval-minutes "${SENTINEL_NHI_INTERVAL_MINUTES:-15}"
)
if [[ -n "${SENTINEL_NHI_REGIONS:-}" ]]; then
  args+=(--regions "${SENTINEL_NHI_REGIONS}")
fi
if [[ -n "${SENTINEL_NHI_ASSUME_ROLE_ARN:-}" ]]; then
  args+=(--assume-role-arn "${SENTINEL_NHI_ASSUME_ROLE_ARN}")
fi

exec /opt/sentinel-nhi/.venv/bin/python -m sentinel_nhi.scheduler "${args[@]}"
