#!/bin/bash
# PKI bootstrap. Runs inside the step-ca image, driven by docker-compose.yml:
#   init_pki.sh ca      create the CA and apply provisioner policy (before step-ca starts)
#   init_pki.sh certs   issue broker, backend and device certificates (step-ca running)
#
# Both stages are idempotent. An existing CA is never replaced, and a certificate
# is only reissued when it is missing, about to expire, or signed by another CA.
#
# Trust note: the "certs" stage plays the role of factory provisioning, which is
# why it may create device keys. At runtime devices create their own keys
# (CLAUDE.md, invariant 8), and device keys are never mounted into the backend.
set -euo pipefail
umask 077

STEP_HOME=/home/step
CA_CONFIG="$STEP_HOME/config/ca.json"
ROOT_CRT="$STEP_HOME/certs/root_ca.crt"
INFRA_PROVISIONER=foe-infra
INFRA_CERT_TTL=2160h

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

log() { echo "[init_pki] $*"; }

secret_file() { # name value -> path of a file holding the value
  printf '%s' "$2" >"$TMP/$1"
  echo "$TMP/$1"
}

for var in STEP_CA_PROVISIONER_PASSWORD STEP_CA_INFRA_PASSWORD; do
  if [[ "${!var}" == CHANGE_ME ]]; then
    log "ERROR: $var is still CHANGE_ME. Run: python infra/scripts/create_env.py"
    exit 1
  fi
done
GATEWAY_PW=$(secret_file gateway_pw "$STEP_CA_PROVISIONER_PASSWORD")
INFRA_PW=$(secret_file infra_pw "$STEP_CA_INFRA_PASSWORD")

stage_ca() {
  if [[ -f "$CA_CONFIG" ]]; then
    log "CA already initialized"
  else
    log "initializing CA"
    # The step-ca image reads the key password from this path at startup.
    mkdir -p "$STEP_HOME/secrets"
    printf '%s' "$STEP_CA_PASSWORD" >"$STEP_HOME/secrets/password"
    step ca init \
      --deployment-type standalone \
      --name "$STEP_CA_NAME" \
      --dns step-ca --dns localhost --dns 127.0.0.1 \
      --address :9000 \
      --provisioner "$STEP_CA_PROVISIONER" \
      --password-file "$STEP_HOME/secrets/password" \
      --provisioner-password-file "$GATEWAY_PW"
  fi

  if ! jq -e --arg n "$INFRA_PROVISIONER" \
    '.authority.provisioners[] | select(.name == $n)' "$CA_CONFIG" >/dev/null; then
    log "adding provisioner $INFRA_PROVISIONER"
    step ca provisioner add "$INFRA_PROVISIONER" --type JWK --create \
      --password-file "$INFRA_PW" --ca-config "$CA_CONFIG"
  fi

  # disableRenewal matters: without it a device could renew directly with step-ca
  # and bypass the detection and decision layers.
  jq --arg gw "$STEP_CA_PROVISIONER" --arg infra "$INFRA_PROVISIONER" \
    --arg ttl "$DEVICE_CERT_TTL" --arg infra_ttl "$INFRA_CERT_TTL" \
    --rawfile tpl /templates/device-leaf.tpl '
    (.authority.provisioners[] | select(.name == $gw)) |= (
      .claims = {minTLSCertDuration: "5m", maxTLSCertDuration: $ttl,
                 defaultTLSCertDuration: $ttl, disableRenewal: true,
                 allowRenewalAfterExpiry: false}
      | .options = {x509: {template: $tpl}})
    | (.authority.provisioners[] | select(.name == $infra)) |= (
      .claims = {minTLSCertDuration: "5m", maxTLSCertDuration: $infra_ttl,
                 defaultTLSCertDuration: $infra_ttl, disableRenewal: true,
                 allowRenewalAfterExpiry: false})
  ' "$CA_CONFIG" >"$TMP/ca.json"

  if cmp -s "$TMP/ca.json" "$CA_CONFIG"; then
    log "provisioner policy unchanged"
  else
    cat "$TMP/ca.json" >"$CA_CONFIG"
    log "provisioner policy applied (restart step-ca if it was already running)"
  fi
}

# issue CN DIR NAME PROVISIONER PASSWORD_FILE TTL REISSUE_BELOW OWNER KEY_MODE [SAN...]
issue() {
  local cn=$1 dir=$2 name=$3 prov=$4 pw=$5 ttl=$6 below=$7 owner=$8 key_mode=$9
  shift 9
  local crt="$dir/$name.crt" key="$dir/$name.key" rc=0

  mkdir -p "$dir"
  install -m 0444 "$ROOT_CRT" "$dir/root_ca.crt"

  step certificate needs-renewal --expires-in "$below" "$crt" >/dev/null 2>&1 || rc=$?
  if [[ $rc -eq 1 && -f "$key" ]] &&
    step certificate verify "$crt" --roots "$ROOT_CRT" >/dev/null 2>&1; then
    log "$cn: current certificate still valid"
  else
    local sans=()
    for san in "$@"; do sans+=(--san "$san"); done
    # Issue into a temp directory so a failure never leaves a mismatched pair.
    step ca certificate "$cn" "$TMP/new.crt" "$TMP/new.key" \
      --kty EC --curve P-256 --not-after "$ttl" \
      --provisioner "$prov" --provisioner-password-file "$pw" \
      --ca-url "$STEP_CA_URL" --root "$ROOT_CRT" --force "${sans[@]}" 2>"$TMP/err" ||
      { cat "$TMP/err" >&2; return 1; }
    install -m 0444 "$TMP/new.crt" "$crt"
    install -m 0400 "$TMP/new.key" "$key"
    rm -f "$TMP/new.crt" "$TMP/new.key"
    log "$cn: issued ($ttl)"
  fi

  chown "$owner" "$dir" "$crt" "$key" "$dir/root_ca.crt"
  chmod "$key_mode" "$key"
  chmod 0755 "$dir"
}

stage_certs() {
  local mosquitto_uid=1883:1883 backend_gid=10001 host_backend host_devices id
  # Keys used from the host belong to whoever owns the mounted directory.
  # The backend container reads its keys through its own group (backend/Dockerfile).
  host_backend=$(stat -c %u /out/backend):$backend_gid
  host_devices=$(stat -c %u:%g /out/devices)

  # A running broker keeps its old certificate until restarted.
  issue mosquitto /out/mosquitto server "$INFRA_PROVISIONER" "$INFRA_PW" \
    "$INFRA_CERT_TTL" 168h "$mosquitto_uid" 0400 mosquitto localhost 127.0.0.1
  issue foe-backend /out/backend backend "$INFRA_PROVISIONER" "$INFRA_PW" \
    "$INFRA_CERT_TTL" 168h "$host_backend" 0440 foe-backend

  # Signs commands sent to devices. Devices get only the public half.
  local cmd_key=/out/backend/command_signing.key cmd_pub=/out/backend/command_signing.pub
  if [[ ! -f "$cmd_key" || ! -f "$cmd_pub" ]]; then
    step crypto keypair "$cmd_pub" "$cmd_key" --kty EC --curve P-256 \
      --no-password --insecure --force 2>/dev/null
    log "command signing key: created"
  fi
  chown "$host_backend" "$cmd_key" "$cmd_pub"
  chmod 0440 "$cmd_key"
  chmod 0444 "$cmd_pub"
  mkdir -p /out/backend/devices
  chmod 0755 /out/backend/devices

  while read -r id; do
    id=${id%$'\r'}
    [[ -z "$id" || "$id" == \#* ]] && continue
    # The ID becomes an MQTT topic segment and a path: allow nothing surprising.
    if [[ ! "$id" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
      log "ERROR: invalid device ID '$id'"
      return 1
    fi
    issue "$id" "/out/devices/$id" device "$STEP_CA_PROVISIONER" "$GATEWAY_PW" \
      "$DEVICE_CERT_TTL" 1h "$host_devices" 0400 "$id"
    install -m 0444 "$cmd_pub" "/out/devices/$id/command_signing.pub"
    # The backend registry needs public certificates only; never the key.
    install -m 0444 "/out/devices/$id/device.crt" "/out/backend/devices/$id.crt"
  done </devices.txt

  log "STEP_CA_FINGERPRINT=$(step certificate fingerprint "$ROOT_CRT")"
}

case "${1:-}" in
  ca) stage_ca ;;
  certs) stage_certs ;;
  *) echo "usage: init_pki.sh ca|certs" >&2; exit 2 ;;
esac
