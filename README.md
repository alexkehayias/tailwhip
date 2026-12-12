# tailwhip

An AWS Lambda that acts as a public webhook ingress for an upstream server running on a Tailscale tailnet.

The Lambda verifies a signature on every request — provider paths (e.g. `/github`) use that sender's native signature scheme, the root path and `/lm-proxy` use a generic HMAC (shared secrets from SSM). For valid signatures, it joins the tailnet via [`tsnet`](https://pkg.go.dev/tailscale.com/tsnet) and forwards the request to the upstream server's Tailscale address. Without a valid signature, anyone who found the URL could proxy arbitrary traffic into your private network — so signature verification is mandatory, not optional.

```
[webhook sender] --HTTPS--> [Lambda Function URL] /<path>
                                |
                             verify signature
                          (provider-native or default HMAC,
                             secret from SSM)
                                |  valid
                             tsnet.Dial(ctx, "tcp", <upstream-tailscale-ip>:1234)
                                |
                             [server on Tailnet]  POST /api/webhook
```

## Prerequisites

- **AWS account** with credentials configured locally (`aws sso login` or `~/.aws/credentials`). The Lambda needs an IAM role (Terraform creates it) but you need creds to run `tofu apply`.
- **OpenTofu** ≥ 1.6 ([install](https://opentofu.org/docs/intro/install/)) — `brew install opentofu` on macOS.
- **Go** ≥ 1.27.4 — for building the Lambda binary. Two floors apply: Go 1.27.3 / 1.26.10 added the `crypto/x509` denylist for the compromised eMudhra intermediate CAs (CVE-2026-111943) — Go does no CRL/OCSP revocation, so a binary built with an older toolchain still trusts them — and `tailscale.com` ≥ v1.106 (which enables post-quantum WireGuard handshakes) requires Go 1.27.4. `lambda/go.mod` pins the higher floor, so an older local Go auto-downloads the pinned toolchain (or fails under `GOTOOLCHAIN=local`).
- **Tailscale admin access** — to generate an auth key for the Lambda.

## Tailscale setup (one-time)

The Lambda joins your tailnet as an ephemeral node so it auto-cleans when the execution environment is recycled (no stale nodes piling up in your admin console).

1. **Generate a Tailscale auth key** at https://login.tailscale.com/admin/settings/keys:
   - Check **Reusable** (so the same key works across cold starts — without this you'd need a new one each time).
   - Check **Ephemeral** (so the node auto-deletes when Lambda recycles).
2. **Generate an HMAC shared secret** for webhook signatures:
   ```bash
   openssl rand -hex 32
   ```
   This is what your webhook sender (GitHub, Stripe, custom script) will use to sign request bodies. Keep it secret.
3. **Store the secrets in SSM** as SecureString parameters — don't put secrets in Terraform state. The Lambda refuses to start if any are missing:
   ```bash
   aws ssm put-parameter \
     --name /tailwhip/ts_authkey \
     --value "tskey-..." \
     --type SecureString

   aws ssm put-parameter \
     --name /tailwhip/default_webhook_secret \
     --value "<openssl rand -hex 32 output>" \
     --type SecureString

   # Required for the /github path. Use the "webhook secret" from your GitHub
   # App or OAuth App's webhook settings.
   aws ssm put-parameter \
     --name /tailwhip/github_webhook_secret \
     --value "<github webhook secret>" \
     --type SecureString

   # Required for the /tailscale path. Use the secret shown when you create
   # the webhook in the Tailscale admin console (tskey-webhook-...).
   aws ssm put-parameter \
     --name /tailwhip/tailscale_webhook_secret \
     --value "<tailscale webhook secret>" \
     --type SecureString

   # Required for the /lm-proxy path. Use the shared secret you configure as
   # METRICS_SECRET in lm-proxy.
   aws ssm put-parameter \
     --name /tailwhip/lm_proxy_webhook_secret \
     --value "<openssl rand -hex 32 output>" \
     --type SecureString
   ```
4. **Tailscale ACLs**: for a personal tailnet with default `* -> *` ACLs, no changes. If your tailnet has restrictive ACLs, allow the Lambda's node (or a `tag:lambda` if you tag it) to reach the upstream server's Tailscale IP address.

## Rotating the auth key

Tailscale auth keys expire after at most 90 days. `bin/roll-tailscale-key.sh`
mints a new 90-day, reusable, ephemeral key with the Tailscale API and
overwrites the `/tailwhip/ts_authkey` SSM parameter that the Lambda reads at
cold start:

```bash
export TAILSCALE_API_KEY="tskey-api-..."   # admin console → Settings → Keys
./bin/roll-tailscale-key.sh                # add --revoke-old to retire prior keys
```

The script needs `curl`, `jq`, and AWS credentials allowed to call
`ssm:PutParameter` on the parameter. It never prints the key — only its ID and
expiry. Warm Lambda environments keep working; only new cold starts read the
new key. Set `TAILSCALE_TAGS=tag:lambda` to tag devices the key enrolls, and
run the script from a scheduled job (cron/EventBridge) before the 90-day expiry.
`--revoke-old` revokes older keys whose description starts with
`tailwhip-lambda` (the keys this script creates) after the new key is stored.

## Deploy

```bash
# 1. Build the Go binary (cross-compile for Amazon Linux 2023, x86_64)
cd lambda && ./build.sh
# → produces lambda/bootstrap (~30MB, ~10s build)

# 2. Deploy — pass your upstream server's Tailscale address, plus per-provider
#    upstreams for any providers you want to enable (github_upstream_url,
#    tailscale_upstream_url, lm_proxy_upstream_url)
cd ..
tofu init
tofu apply \
  -var region="<your-aws-region>" \
  -var target_url="http://<your-tailscale-ip>:1234/webhook" \
  -var github_upstream_url="http://<your-tailscale-ip>:1234/github-webhook" \
  -var tailscale_upstream_url="http://<your-tailscale-ip>:1234/tailscale-webhook" \
  -var lm_proxy_upstream_url="http://<your-tailscale-ip>:1234/api/webhook/lm-proxy"

# 3. Read the output
tofu output function_url
```

For a one-shot version of steps 1–2, run `./bin/deploy.sh` with the same `-var`
flags — it runs the Go checks, rebuilds the binary, then `tofu apply`. Run
`tofu init` once beforehand.

The upstream server **must be listening on a Tailnet-reachable address** — not `127.0.0.1`. Use your Tailscale IPv4 (`tailscale ip -4` to find it) or bind `0.0.0.0`. If the server binds to `127.0.0.1`, the Lambda can't reach it.

The `target_url` is the **default** upstream (used by the `/` path) and should include the full path (e.g., `/api/webhook`). Each enabled provider forwards to its own upstream (see [Providers](#providers)). The Lambda forwards verbatim — method, path, headers, body — so any upstream route works.

## Sending a webhook

Sign `timestamp + "." + body` with HMAC-SHA256 using the secret from SSM, and send both `X-Webhook-Timestamp` and `X-Webhook-Signature` headers. The Lambda rejects requests where the timestamp is more than ±5 minutes from now (replay protection) or if the signature is missing/invalid.

```bash
SECRET=$(aws ssm get-parameter \
  --name /tailwhip/default_webhook_secret \
  --with-decryption --query Parameter.Value --output text)

BODY='{"event":"test","data":"hello"}'
TS=$(date +%s)
SIG="sha256=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $NF}')"

curl -X POST "$(tofu output -raw function_url)" \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Timestamp: $TS" \
  -H "X-Webhook-Signature: $SIG" \
  -d "$BODY"
# → 200, upstream server logs the request
```

Missing/stale timestamp or bad signature → `401` (Lambda rejects before dialing Tailscale). Upstream server down → `502`. Successful forward returns the upstream response verbatim.

For a ready-made version of the above, run `./bin/live_test.sh` (needs AWS credentials for the deployment account, plus `tofu`, `openssl`, and `curl`).

## Providers

The Lambda routes by URL path. The root `/` (and any non-reserved path) uses the generic HMAC scheme above and forwards to the default `TARGET_URL`. Reserved paths are verified with that sender's native signature and forwarded to that provider's **own** upstream URL. A provider is enabled by setting its upstream URL Terraform variable; if it's left empty, the provider is disabled and its path returns `404`.

Path matching is case-sensitive, but repeated and trailing slashes are normalized — `/github`, `/github/`, and `//github` all route to the `/github` provider. Provider URLs are built from the `function_url` output, which already ends in `/`, so append the path directly (`$(tofu output -raw function_url)github`).

| Path | Verified with | Secret in SSM | Upstream (Terraform var → env var) |
|------|---------------|---------------|-------------------------------------|
| `/` (default) | `X-Webhook-Signature` over `timestamp.body` | `/tailwhip/default_webhook_secret` | `target_url` → `TARGET_URL` |
| `/github` | `X-Hub-Signature-256` (`sha256=` HMAC over the raw body) | `/tailwhip/github_webhook_secret` | `github_upstream_url` → `GITHUB_UPSTREAM_URL` |
| `/lm-proxy` | `X-Webhook-Signature` (`sha256=` HMAC over `timestamp.body`) | `/tailwhip/lm_proxy_webhook_secret` | `lm_proxy_upstream_url` → `LM_PROXY_UPSTREAM_URL` |
| `/tailscale` | `Tailscale-Webhook-Signature` (`v1=` HMAC over `timestamp.body`) | `/tailwhip/tailscale_webhook_secret` | `tailscale_upstream_url` → `TAILSCALE_UPSTREAM_URL` |

### GitHub

1. Create a GitHub App or OAuth App and set its **webhook URL** to `$(tofu output -raw function_url)github` and a **webhook secret** of your choosing.
2. Store that same secret as `/tailwhip/github_webhook_secret` in SSM (SecureString).
3. Set `github_upstream_url` in Terraform to the Tailnet URL of the service that should receive GitHub webhooks, then `tofu apply`.
4. GitHub signs the raw request body with HMAC-SHA256 and sends it as `X-Hub-Signature-256: sha256=...`. GitHub sends no timestamp, so replay safety relies on the secret staying secret.

### Tailscale

1. In the Tailscale admin console, open **Settings → Webhooks** and add a webhook with the endpoint URL `$(tofu output -raw function_url)tailscale`. Subscribe it to the **Node created** (`nodeCreated`) event — or any other events you want forwarded. Tailscale shows a secret of the form `tskey-webhook-...`; save it.
2. Store that secret as `/tailwhip/tailscale_webhook_secret` in SSM (SecureString).
3. Set `tailscale_upstream_url` in Terraform to the Tailnet URL of the service that should receive Tailscale webhooks, then `tofu apply`.
4. Tailscale sends `Tailscale-Webhook-Signature: t=<unix>,v1=<hex>`, where the hex is HMAC-SHA256 over `<unix>.<raw body>`. The Lambda rejects timestamps more than ±5 minutes from now and accepts any matching `v1=` signature (Tailscale may include several during secret rotation). The body is a JSON array of events, forwarded verbatim — so the upstream receives the full batch, including `nodeCreated` events.

### lm-proxy

[lm-proxy](https://github.com/alexkehayias/lm-proxy) posts token usage after each proxied LLM request. It uses the same generic HMAC scheme as the default path, but with its own secret and upstream so it doesn't share a route with other senders.

1. Generate a shared secret (`openssl rand -hex 32`) and store it as `/tailwhip/lm_proxy_webhook_secret` in SSM (SecureString).
2. Set `lm_proxy_upstream_url` in Terraform to the hq endpoint (e.g. `http://<tailnet-ip>:2222/api/webhook/lm-proxy`), then `tofu apply`.
3. Configure lm-proxy with `--metrics-url "$(tofu output -raw function_url)lm-proxy"` and `--metrics-secret "<the same secret>"` (or the `METRICS_URL` / `METRICS_SECRET` env vars in Docker).

lm-proxy sends `X-Webhook-Timestamp: <unix>` and `X-Webhook-Signature: sha256=<hex HMAC-SHA256 over "<unix>.<raw body>">`. The Lambda rejects timestamps more than ±5 minutes from now, so the sender's clock must be NTP-synced.

The default secret and each **enabled** provider's secret are required at cold start — if a required one is missing, the Lambda won't start. A provider whose upstream URL isn't set is disabled: its secret isn't required, and its path returns `404`.

## Post-quantum cryptography

CISA/NSA/ONCD's December 2026 joint statement and Executive Order 14412 call for accelerated post-quantum readiness. This project's cryptographic surface is:

| Hop | Algorithm | Quantum posture |
|-----|-----------|-----------------|
| Webhook signatures (default + all providers) | HMAC-SHA256 | **Safe.** Symmetric: Grover's algorithm only halves the margin (a 256-bit key keeps ~128-bit security). The schemes are dictated by each sender, so they can't be swapped for PQ signatures. |
| Lambda → SSM (cold start) | TLS via Go `crypto/tls` | **Hybrid PQ by default.** Go ≥ 1.24 offers `X25519MLKEM768` first and falls back to classical groups if an endpoint doesn't support it. No code change needed. |
| Lambda → upstream | WireGuard via Tailscale/tsnet | **Hybrid PQ as of `tailscale.com` v1.106.** Handshakes add ML-KEM-768 (`Noise_IKhfs+psk2_25519+MLKEM768`). Both ends must run Tailscale ≥ 1.106; an older peer falls back to classical WireGuard. This module pins ≥ v1.106.4 — keep it there, and upgrade the upstream server's Tailscale client too. |
| Sender → Lambda Function URL | TLS (AWS-managed) | Not configurable here; depends on AWS and the sender's TLS stack. HMAC still protects integrity, but payload confidentiality has the residual "harvest now, decrypt later" exposure. |
| Tailscale node identity | Ed25519 | Signature scheme remains classical; managed by the Tailscale control plane, not this repo. |

No asymmetric keys or certificates live in this repository. The actionable PQC work is the Tailscale dependency floor above (and upgrading the upstream's Tailscale client to match).

## Verification

### Cold start

First request after ~15min idle pays tsnet bootstrap (2–5s). Subsequent requests in the same warm execution environment are <100ms. Check CloudWatch:

```bash
aws logs tail /aws/lambda/tailwhip --follow
# Look for: "initialized: target=..." on cold start, HMAC failures (WARN), forwards (INFO)
```

`Init Duration` in CloudWatch metrics should be under 10s. If it's higher, the tsnet auth may be failing — check that the SSM parameter value is a valid reusable + ephemeral key.

### Tailscale admin

Confirm the `tailwhip` node appears in https://login.tailscale.com/admin/machines when the Lambda runs. Ephemeral nodes disappear after idle — that's expected, not a bug.

## Files

| File | Purpose |
|------|---------|
| `lambda/main.go` | Go handler: SSM fetch, tsnet start, path routing + default HMAC verify, reverse proxy forward. |
| `lambda/providers.go` | Provider registry + native signature verifiers (e.g. GitHub). |
| `lambda/providers_test.go` | Unit tests for the provider verifiers and path routing. |
| `lambda/handler_lmproxy_test.go` | End-to-end handler test for the `/lm-proxy` path (routing → verify → forward). |
| `lambda/handler_tailscale_test.go` | End-to-end handler test for the `/tailscale` path (routing → verify → forward). |
| `lambda/build.sh` | Cross-compile to `bootstrap` (linux/amd64, CGO disabled). |
| `main.tf` | AWS + archive providers, region config. |
| `variables.tf` | Input vars: `target_url`, `github_upstream_url`, `tailscale_upstream_url`, `lm_proxy_upstream_url`, `region`, `tailscale_hostname`. |
| `lambda.tf` | Lambda function, IAM role (scoped SSM read), Function URL, log group. |
| `outputs.tf` | `function_url`, `log_group_name`. |

Secrets (`ts_authkey`, `default_webhook_secret`, `github_webhook_secret`, `tailscale_webhook_secret`, ...) live in SSM Parameter Store, **not** in this directory. The IAM role grants `ssm:GetParameters` on `/tailwhip/*` — the Go code fetches them at cold start.
