#!/usr/bin/env bash
#
# roll-tailscale-key.sh — mint a fresh Tailscale auth key and store it in SSM.
#
# The Lambda reads its tsnet auth key from the SSM SecureString parameter
# /tailwhip/ts_authkey at cold start. Tailscale auth keys expire after at most
# 90 days, so this script creates a new 90-day, reusable, ephemeral key via the
# Tailscale API and overwrites that parameter.
#
# Usage:
#   export TAILSCALE_API_KEY="tskey-api-..."   # admin console -> Settings -> Keys
#   ./bin/roll-tailscale-key.sh
#
#   # After storing the new key, also revoke older keys this script created:
#   ./bin/roll-tailscale-key.sh --revoke-old
#
# Environment:
#   TAILSCALE_API_KEY     required — Tailscale API access token
#   TAILSCALE_TAILNET     tailnet name/ID, or "-" for the key's own tailnet
#                         (default: -)
#   TAILSCALE_TAGS        optional comma-separated tags, e.g. "tag:lambda"
#                         (each entry must start with "tag:")
#   SSM_PARAM_NAME        SSM parameter to update
#                         (default: /tailwhip/ts_authkey)
#   TAILSCALE_API_BASE    API base URL (default: https://api.tailscale.com)
#   AWS_REGION            passed to the aws CLI when set
#
# Requires: curl (>= 7.76 for --fail-with-body), jq, aws. The AWS credentials
# must be allowed to call ssm:PutParameter on the parameter. The new key value
# is never printed — only its ID and expiry.
#
# The Lambda caches the key for the lifetime of an execution environment, so
# warm environments keep working; only new cold starts read the new key.
set -euo pipefail
umask 077

readonly EXPIRY_SECONDS=7776000 # 90 days — Tailscale's maximum for auth keys
readonly DEFAULT_PARAM="/tailwhip/ts_authkey"
readonly KEY_DESC_PREFIX="tailwhip-lambda"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
info() { printf '==> %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: roll-tailscale-key.sh [--revoke-old] [--param PATH]

  --revoke-old   After storing the new key, revoke older non-revoked keys whose
                 description starts with "tailwhip-lambda" (i.e. keys this
                 script created).
  --param PATH   SSM parameter to overwrite (default: /tailwhip/ts_authkey).
  -h, --help     Show this help.

Required env:
  TAILSCALE_API_KEY   Tailscale API access token.

Optional env:
  TAILSCALE_TAILNET   Tailnet name/ID, or "-" for the key's own tailnet (default: -).
  TAILSCALE_TAGS      Comma-separated tags, e.g. "tag:lambda".
  SSM_PARAM_NAME      Same as --param.
  TAILSCALE_API_BASE  API base URL (default: https://api.tailscale.com).
  AWS_REGION          Passed to the aws CLI when set.

Requires: curl, jq, aws.
EOF
}

# --- arguments ---------------------------------------------------------------

revoke_old=0
param="${SSM_PARAM_NAME:-$DEFAULT_PARAM}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --revoke-old)
      revoke_old=1
      shift
      ;;
    --param)
      [[ $# -ge 2 ]] || die "--param requires a value"
      param="$2"
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (try --help)"
      ;;
  esac
done

# --- prerequisites -----------------------------------------------------------

for cmd in curl jq aws; do
  command -v "$cmd" >/dev/null 2>&1 || die "required command not found: $cmd"
done

[[ -n "${TAILSCALE_API_KEY:-}" ]] || die "TAILSCALE_API_KEY is not set"
# Tolerate a trailing newline from `export TAILSCALE_API_KEY=$(cat ...)`.
TAILSCALE_API_KEY="$(printf '%s' "$TAILSCALE_API_KEY" | tr -d '[:space:]')"
[[ -n "$TAILSCALE_API_KEY" ]] || die "TAILSCALE_API_KEY is empty"
# The key is passed to curl via a config file on stdin, so it never appears in
# `ps`. Keep that file format safe.
case "$TAILSCALE_API_KEY" in
  *'"'*) die "TAILSCALE_API_KEY contains characters unsupported by this script" ;;
  *\\*) die "TAILSCALE_API_KEY contains characters unsupported by this script" ;;
esac

tailnet="${TAILSCALE_TAILNET:-}"
[[ -n "$tailnet" ]] || tailnet="-"
tailnet_enc="$(jq -rn --arg t "$tailnet" '$t | @uri')"

api_base="${TAILSCALE_API_BASE:-https://api.tailscale.com}"
api_base="${api_base%/}"

tags="${TAILSCALE_TAGS:-}"
if [[ -n "$tags" ]]; then
  IFS=',' read -r -a tag_list <<<"$tags"
  for tag in "${tag_list[@]}"; do
    tag="$(printf '%s' "$tag" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [[ -n "$tag" ]] || continue
    [[ "$tag" == tag:* ]] || die "TAILSCALE_TAGS entry must start with 'tag:': $tag"
  done
fi

# --- Tailscale API -----------------------------------------------------------

# ts_api METHOD PATH [JSON_BODY]
# Prints the response body. Non-2xx responses fail (with the body preserved by
# --fail-with-body) and are reported by the caller. The API token is supplied
# through curl's config on stdin, not argv.
ts_api() {
  local method="$1" path="$2" body="${3:-}"
  local -a args=(-sS --fail-with-body -X "$method")
  if [[ -n "$body" ]]; then
    args+=(-H "Content-Type: application/json" -d "$body")
  fi
  args+=("$api_base$path")
  printf 'user = "%s:"\n' "$TAILSCALE_API_KEY" | curl --config - "${args[@]}"
}

description="$KEY_DESC_PREFIX rotated $(date -u +%Y-%m-%dT%H:%M:%SZ)"
payload="$(
  jq -n \
    --arg desc "$description" \
    --arg tags "$tags" \
    --argjson expiry "$EXPIRY_SECONDS" \
    '{
       capabilities: {
         devices: {
           create: {
             reusable: true,
             ephemeral: true,
             preauthorized: true
           }
         }
       },
       expirySeconds: $expiry,
       description: $desc
     }
     | if ($tags | length) > 0 then
         .capabilities.devices.create.tags =
           ($tags | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0)))
       else . end'
)" || die "failed to build the Tailscale API request body"

info "requesting a 90-day ephemeral reusable auth key from Tailscale"
if ! create_resp="$(ts_api POST "/api/v2/tailnet/$tailnet_enc/keys" "$payload")"; then
  die "Tailscale API request failed: ${create_resp:-<no response>}"
fi

new_key="$(printf '%s' "$create_resp" | jq -r '.key // empty')" ||
  die "could not parse the Tailscale API response"
new_id="$(printf '%s' "$create_resp" | jq -r '.id // empty')" ||
  die "could not parse the Tailscale API response"
new_expires="$(printf '%s' "$create_resp" | jq -r '.expires // empty')" ||
  die "could not parse the Tailscale API response"

[[ -n "$new_key" ]] || die "Tailscale API returned no key"
[[ "$new_key" == tskey-auth-* ]] || die "unexpected auth key format from Tailscale API"
[[ -n "$new_id" ]] || die "Tailscale API returned no key ID"

# --- SSM ---------------------------------------------------------------------

info "storing the new key in SSM parameter $param"
tmpdir="${TMPDIR:-/tmp}"
tmp="$(mktemp "${tmpdir%/}/tailwhip-authkey.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

# Use --cli-input-json from a 0600 file so the key never appears in argv.
jq -n --arg name "$param" --arg value "$new_key" \
  '{Name: $name, Value: $value, Type: "SecureString", Overwrite: true}' >"$tmp" ||
  die "failed to write the SSM request file"

aws_args=(ssm put-parameter --cli-input-json "file://$tmp" --output json)
if [[ -n "${AWS_REGION:-}" ]]; then
  aws_args+=(--region "$AWS_REGION")
fi

if ! aws "${aws_args[@]}" >/dev/null; then
  printf 'error: failed to store the new key in SSM parameter %s\n' "$param" >&2
  printf 'error: revoking unused key %s so it is not left orphaned\n' "$new_id" >&2
  enc_id="$(jq -rn --arg v "$new_id" '$v | @uri')"
  ts_api DELETE "/api/v2/tailnet/$tailnet_enc/keys/$enc_id" >/dev/null 2>&1 || true
  exit 1
fi

rm -f "$tmp"
trap - EXIT

info "new auth key stored"
printf '    key id:  %s\n' "$new_id"
printf '    expires: %s\n' "${new_expires:-unknown}"
printf '    ssm:     %s\n' "$param"
printf '    note:    the key value is not printed; the Lambda reads it at cold start\n'

# --- optional revocation -----------------------------------------------------

if [[ "$revoke_old" -eq 1 ]]; then
  info "looking for older keys created by this script"
  if ! list_resp="$(ts_api GET "/api/v2/tailnet/$tailnet_enc/keys?all=true")"; then
    die "could not list Tailscale keys: ${list_resp:-<no response>}"
  fi

  old_ids="$(
    printf '%s' "$list_resp" | jq -r \
      --arg prefix "$KEY_DESC_PREFIX" \
      --arg newid "$new_id" \
      '.keys[]?
       | select((.revoked // "") == "")
       | select((.description // "") | startswith($prefix))
       | select(.id != $newid)
       | .id'
  )" || die "could not parse the Tailscale key list"

  revoked=0
  while IFS= read -r id; do
    [[ -n "$id" ]] || continue
    enc_id="$(jq -rn --arg v "$id" '$v | @uri')"
    if ts_api DELETE "/api/v2/tailnet/$tailnet_enc/keys/$enc_id" >/dev/null; then
      printf '    revoked %s\n' "$id"
      revoked=$((revoked + 1))
    else
      printf 'warning: failed to revoke %s\n' "$id" >&2
    fi
  done <<<"$old_ids"
  info "revoked $revoked old key(s)"
fi
