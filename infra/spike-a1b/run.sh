#!/usr/bin/env bash
# A-1b spike (#112): Keycloak X.509 sign-in with a FreeIPA-issued certificate whose private key
# lives on a SoftHSM2 virtual card. Runs on a free GitHub runner with Docker ($0).
#
#  runner (operator's desk)            docker network "nad"
#  ┌─────────────────────────┐        ┌──────────────────────────────┐
#  │ SoftHSM2 "card-op1"     │  mTLS  │ Keycloak  realm nad          │  LDAP + OCSP
#  │  key never leaves card  │ ─────► │  X509 direct grant, ≤15 min  │ ──────────► FreeIPA (ipa.nad.test)
#  │ client: openssl/curl    │        │  deny if not in a NAD group  │             users, groups, CA
#  └─────────────────────────┘        └──────────────────────────────┘
#
# Every result is printed as "SPIKE <case>: PASS|FAIL <detail>". Exit code is non-zero if the
# main question (sign-in works with a FreeIPA card) fails; the refusal cases are reported for
# the write-up and also fail the run if any refusal is let through.
#
# All passwords and PINs are random, generated per run, never printed, and thrown away with the
# runner. No real data.
set -euo pipefail

WORK="${WORK:-$(mktemp -d)}"
IPA_IMAGE="${IPA_IMAGE:-quay.io/freeipa/freeipa-server:almalinux-9}"
KC_IMAGE="${KC_IMAGE:-quay.io/keycloak/keycloak:26.8.1}"
DOMAIN=nad.test
REALM_KRB=NAD.TEST
BASE_DN="dc=nad,dc=test"
SOFTHSM_MODULE=/usr/lib/softhsm/libsofthsm2.so
FAILED=0
# GATEWAY=1: the A-1b build. Cards connect to the NAD sign-in gateway (GW_BIN), which is the only
# way to Keycloak; Keycloak is not published outside the private network and reads the verified
# card from the gateway's header. GATEWAY=0: the original spike (cards straight to Keycloak).
GATEWAY="${GATEWAY:-0}"
GW_BIN="${GW_BIN:-}"
GW_IMAGE="${GW_IMAGE:-ubuntu:24.04}"

rand() { openssl rand -hex 16; }
ADMIN_PW="$(rand)"; DM_PW="$(rand)"; KC_PW="$(rand)"; CARD_PIN="$(rand | cut -c1-8)"; SO_PIN="$(rand | cut -c1-8)"
if [ -n "${GITHUB_ACTIONS:-}" ]; then
  for s in "$ADMIN_PW" "$DM_PW" "$KC_PW" "$CARD_PIN" "$SO_PIN"; do echo "::add-mask::$s"; done
fi

result() { # case, PASS|FAIL|FINDING, detail. A FINDING is a real result to act on in the build,
            # not a failure of the spike's question.
  echo "SPIKE $1: $2 ${3:-}" | tee -a "$WORK/results.txt"
  [ "$2" = FAIL ] && FAILED=1 || true
}

ipa_exec() { docker exec -i ipa bash -c "echo '$ADMIN_PW' | kinit admin >/dev/null && $1"; }

# ---------------------------------------------------------------- 1. FreeIPA ------------
start_ipa() {
  docker network create nad >/dev/null
  mkdir -p "$WORK/ipa-data"
  # systemd runs inside the FreeIPA image. On a cgroup-v2 host it needs a writable cgroup tree:
  # host cgroup namespace + /sys/fs/cgroup read-write. That weakens isolation, which is fine on a
  # throwaway CI runner and is NOT how production runs FreeIPA (ADR-003: dedicated hosts).
  docker run -dt --name ipa -h ipa.$DOMAIN --network nad --network-alias ipa-ca.$DOMAIN \
    --read-only --tmpfs /run --tmpfs /tmp --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    -v "$WORK/ipa-data:/data" "$IPA_IMAGE" \
    ipa-server-install -U -r "$REALM_KRB" -n "$DOMAIN" --no-ntp --no-host-dns --skip-mem-check \
      -a "$ADMIN_PW" -p "$DM_PW" >/dev/null
  echo "waiting for FreeIPA install (several minutes)…"
  for _ in $(seq 1 180); do
    if docker logs ipa 2>&1 | grep -q "FreeIPA server configured."; then echo "FreeIPA up"; return; fi
    if [ "$(docker inspect -f '{{.State.Running}}' ipa)" != true ]; then
      ipa_diagnostics; echo "FreeIPA container stopped"; exit 1
    fi
    sleep 10
  done
  ipa_diagnostics; echo "FreeIPA install timed out"; exit 1
}

# Everything we can see about a failed FreeIPA start, in the job log (artifacts are not always
# readable from where the spike is reviewed).
ipa_diagnostics() {
  echo "--- docker inspect"; docker inspect -f 'exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}}' ipa || true
  echo "--- docker logs (last 80)"; docker logs ipa 2>&1 | tail -80 || true
  echo "--- install log (last 60)"; tail -60 "$WORK/ipa-data/var/log/ipaserver-install.log" 2>/dev/null || sudo tail -60 "$WORK/ipa-data/var/log/ipaserver-install.log" 2>/dev/null || true
  echo "--- host"; docker info --format 'cgroup={{.CgroupVersion}} driver={{.CgroupDriver}} runtime={{.DefaultRuntime}}' || true
}

add_test_users() { # the three test people (DEPLOYED=1: the group already exists)
  ipa_exec "ipa user-add op1 --first=Test --last=Operator >/dev/null
            ipa group-add-member nad-operators --users=op1 >/dev/null
            ipa user-add nogroup1 --first=No --last=Group >/dev/null
            ipa user-add revoked1 --first=Revoked --last=Operator >/dev/null
            ipa group-add-member nad-operators --users=revoked1 >/dev/null"
}

setup_ipa_users() {
  ipa_exec "ipa group-add nad-operators --desc='NAD operators' >/dev/null
            ipa user-add op1 --first=Test --last=Operator >/dev/null
            ipa group-add-member nad-operators --users=op1 >/dev/null
            ipa user-add nogroup1 --first=No --last=Group >/dev/null
            ipa user-add revoked1 --first=Revoked --last=Operator >/dev/null
            ipa group-add-member nad-operators --users=revoked1 >/dev/null"
  # FINDING: FreeIPA's default profile (caIPAserviceCert) accepts RSA keys only, but NAD cards
  # are P-256 (ADR-003; A-1a refuses other card keys). Add a card profile for P-256 keys, copied
  # from the default with only the key-type constraint changed, and allow it for users.
  ipa_exec "ipa certprofile-show caIPAserviceCert --out=/tmp/base.cfg >/dev/null
            sed -e 's/^profileId=.*/profileId=nadCardP256/' \
                -e 's/^desc=.*/desc=NAD smart card, P-256/' \
                -e 's/^name=.*/name=NAD smart card P-256/' \
                -e 's/constraint.params.keyType=.*/constraint.params.keyType=EC/' \
                -e 's/constraint.params.keyParameters=.*/constraint.params.keyParameters=nistp256/' \
                /tmp/base.cfg > /tmp/card.cfg
            grep -E 'keyType|keyParameters|profileId' /tmp/card.cfg
            ipa certprofile-import nadCardP256 --file=/tmp/card.cfg --desc='NAD smart card, P-256' --store=TRUE >/dev/null
            ipa caacl-add nadCardUsers --usercat=all >/dev/null
            ipa caacl-add-profile nadCardUsers --certprofiles=nadCardP256 >/dev/null
            ipa caacl-add-ca nadCardUsers --cas=ipa >/dev/null"
  docker exec ipa cat /etc/ipa/ca.crt > "$WORK/ipa-ca.pem"
}

# ---------------------------------------------------------------- 2. virtual cards ------
export SOFTHSM2_CONF="$WORK/softhsm2.conf"
mkdir -p "$WORK/tokens"
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\n' "$WORK" > "$SOFTHSM2_CONF"
cat > "$WORK/openssl-pkcs11.cnf" <<EOF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = $SOFTHSM_MODULE
activate = 1
EOF

# Makes a card for a user, gets FreeIPA to certify the card's key. The private key is generated
# inside the card and never exported.
make_card() { # user
  local u=$1
  softhsm2-util --init-token --free --label "card-$u" --pin "$CARD_PIN" --so-pin "$SO_PIN" >/dev/null
  pkcs11-tool --module "$SOFTHSM_MODULE" --token-label "card-$u" --login --pin "$CARD_PIN" \
    --keypairgen --key-type EC:prime256v1 --label "$u" --id 01 >/dev/null
  OPENSSL_CONF="$WORK/openssl-pkcs11.cnf" openssl req -new -provider pkcs11 -provider default \
    -key "pkcs11:token=card-$u;object=$u;type=private?pin-value=$CARD_PIN" \
    -subj "/O=$REALM_KRB/CN=$u" -out "$WORK/$u.csr"
  # The container's root is read-only; /tmp is a writable tmpfs. Stream files in and out.
  docker exec -i ipa bash -c "cat > /tmp/$u.csr" < "$WORK/$u.csr"
  ipa_exec "ipa cert-request /tmp/$u.csr --principal=$u --profile-id=nadCardP256 --certificate-out=/tmp/$u.pem >/dev/null"
  docker exec ipa cat "/tmp/$u.pem" > "$WORK/$u.pem"
  # Put the certificate on the card next to its key, like a PIV card.
  openssl x509 -in "$WORK/$u.pem" -outform der -out "$WORK/$u.der"
  pkcs11-tool --module "$SOFTHSM_MODULE" --token-label "card-$u" --login --pin "$CARD_PIN" \
    --write-object "$WORK/$u.der" --type cert --label "$u" --id 01 >/dev/null
}

# A card from a CA nobody trusts (the attacker's). Its key may as well be a file.
make_rogue_card() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj "/CN=Rogue CA" -keyout "$WORK/rogue-ca.key" -out "$WORK/rogue-ca.pem" 2>/dev/null
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/O=$REALM_KRB/CN=op1" -keyout "$WORK/rogue.key" -out "$WORK/rogue.csr" 2>/dev/null
  # A realistic card from another CA: X.509 v3 with the same uses as a real card.
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n' > "$WORK/rogue.ext"
  openssl x509 -req -in "$WORK/rogue.csr" -CA "$WORK/rogue-ca.pem" -CAkey "$WORK/rogue-ca.key" \
    -CAcreateserial -days 1 -extfile "$WORK/rogue.ext" -out "$WORK/rogue.pem" 2>/dev/null
}

# ---------------------------------------------------------------- 3. Keycloak -----------
start_keycloak() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" \
    -keyout "$WORK/kc.key" -out "$WORK/kc.pem" 2>/dev/null
  mkdir -p "$WORK/kc-certs"
  cp "$WORK/kc.pem" "$WORK/kc.key" "$WORK/ipa-ca.pem" "$WORK/kc-certs/"
  chmod 644 "$WORK/kc-certs/"*
  if [ "$GATEWAY" = 1 ]; then start_keycloak_behind_gateway; return; fi
  docker run -d --name kc --network nad -p 8443:8443 \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$KC_PW" \
    -v "$WORK/kc-certs:/certs:ro" "$KC_IMAGE" start-dev \
    --https-certificate-file=/certs/kc.pem --https-certificate-key-file=/certs/kc.key \
    --https-client-auth=request --truststore-paths=/certs/ipa-ca.pem --http-enabled=true \
    --spi-events-listener--jboss-logging--success-level=info --spi-events-listener--jboss-logging--error-level=warn \
    --log-level=INFO,org.keycloak.authentication.authenticators.x509:DEBUG >/dev/null
  for _ in $(seq 1 60); do
    curl -sk https://localhost:8443/realms/master >/dev/null 2>&1 && { echo "Keycloak up"; return; }
    sleep 3
  done
  docker logs kc 2>&1 | tail -60; echo "Keycloak did not start"; exit 1
}

# Keycloak with no published port: only containers on the "nad" network reach it. It takes the
# card from the gateway's header (its "nginx" lookup reads a URL-encoded PEM) and still checks the
# chain itself against the FreeIPA CA (defence in depth).
start_keycloak_behind_gateway() {
  docker run -d --name kc --network nad \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$KC_PW" \
    -v "$WORK/kc-certs:/certs:ro" "$KC_IMAGE" start-dev \
    --http-enabled=true --proxy-headers=xforwarded --truststore-paths=/certs/ipa-ca.pem \
    --spi-x509cert-lookup--provider=nginx \
    --spi-x509cert-lookup--nginx--ssl-client-cert=ssl-client-cert \
    --spi-x509cert-lookup--nginx--ssl-cert-chain-prefix=ssl-client-cert-chain \
    --spi-x509cert-lookup--nginx--certificate-chain-length=1 \
    --spi-events-listener--jboss-logging--success-level=info --spi-events-listener--jboss-logging--error-level=warn >/dev/null
  for _ in $(seq 1 60); do
    docker logs kc 2>&1 | grep -q "Listening on:" && { echo "Keycloak up (private network only)"; return; }
    sleep 3
  done
  docker logs kc 2>&1 | tail -60; echo "Keycloak did not start"; exit 1
}

start_gateway() {
  [ -x "$GW_BIN" ] || { echo "GW_BIN not set or not executable"; exit 1; }
  mkdir -p "$WORK/gw"; cp "$GW_BIN" "$WORK/gw/nexus-signin-gateway"
  local kc_ip
  kc_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "nad").IPAddress}}' kc)
  docker run -d --name gw --network nad -p 8443:8443 \
    -v "$WORK/gw:/gw:ro" -v "$WORK/kc-certs:/certs:ro" \
    -e NAD_GW_LISTEN=0.0.0.0:8443 -e NAD_GW_NODE=core-signin-01 \
    -e NAD_GW_CERT=/certs/kc.pem -e NAD_GW_KEY=/certs/kc.key -e NAD_GW_CARD_CA=/certs/ipa-ca.pem \
    -e NAD_GW_UPSTREAM="$kc_ip:8080" -e NAD_GW_UPSTREAM_HOST=localhost:8443 \
    -e NAD_GW_TOKEN_PATH=/realms/nad/protocol/openid-connect/token \
    "$GW_IMAGE" /gw/nexus-signin-gateway >/dev/null
  # Wait for its "listening" line, not a test connection: the gateway audits every connection,
  # a readiness probe included.
  for _ in $(seq 1 30); do
    docker logs gw 2>&1 >/dev/null | grep -q "listening on" && { echo "gateway up"; return; }
    sleep 1
  done
  docker logs gw 2>&1 | tail -30; echo "gateway did not start"; exit 1
}

kcadm() { docker exec -i kc /opt/keycloak/bin/kcadm.sh "$@"; }

configure_keycloak() {
  kcadm config credentials --server http://localhost:8080 --realm master --user admin --password "$KC_PW" >/dev/null
  # Realm: access tokens 15 minutes; nothing granted by default.
  kcadm create realms -s realm=nad -s enabled=true -s accessTokenLifespan=900 \
    -s eventsEnabled=true -s 'enabledEventTypes=["LOGIN","LOGIN_ERROR"]' -s eventsExpiration=86400 >/dev/null
  for r in operator nad-access; do kcadm create roles -r nad -s name=$r >/dev/null; done
  local def
  def=$(kcadm get roles/default-roles-nad -r nad --fields id --format csv --noquotes)
  for r in offline_access uma_authorization; do
    kcadm remove-roles -r nad --rid "$def" --rolename $r 2>/dev/null || true
  done
  # The default role must grant nothing at all, not even account self-service.
  kcadm remove-roles -r nad --rid "$def" --cclientid account --rolename view-profile --rolename manage-account 2>/dev/null || true

  # Directory: FreeIPA over LDAP, read-only, no cache, no import (nothing kept in Keycloak).
  local ldap
  ldap=$(kcadm create components -r nad -i -s name=freeipa -s providerId=ldap \
    -s providerType=org.keycloak.storage.UserStorageProvider \
    -s 'config.vendor=["rhds"]' -s 'config.connectionUrl=["ldap://ipa.'$DOMAIN'"]' \
    -s 'config.usersDn=["cn=users,cn=accounts,'$BASE_DN'"]' \
    -s 'config.bindDn=["uid=admin,cn=users,cn=accounts,'$BASE_DN'"]' \
    -s 'config.bindCredential=["'"$ADMIN_PW"'"]' -s 'config.authType=["simple"]' \
    -s 'config.usernameLDAPAttribute=["uid"]' -s 'config.rdnLDAPAttribute=["uid"]' \
    -s 'config.uuidLDAPAttribute=["ipaUniqueID"]' \
    -s 'config.userObjectClasses=["inetOrgPerson, organizationalPerson"]' \
    -s 'config.editMode=["READ_ONLY"]' -s 'config.cachePolicy=["NO_CACHE"]' \
    -s 'config.importEnabled=["false"]' -s 'config.searchScope=["1"]' -s 'config.enabled=["true"]')
  local gm
  gm=$(kcadm create components -r nad -i -s name=groups -s providerId=group-ldap-mapper \
    -s providerType=org.keycloak.storage.ldap.mappers.LDAPStorageMapper -s parentId="$ldap" \
    -s 'config."groups.dn"=["cn=groups,cn=accounts,'$BASE_DN'"]' \
    -s 'config."group.name.ldap.attribute"=["cn"]' -s 'config."group.object.classes"=["groupOfNames"]' \
    -s 'config."membership.ldap.attribute"=["member"]' -s 'config."membership.attribute.type"=["DN"]' \
    -s 'config."membership.user.ldap.attribute"=["uid"]' -s 'config.mode=["READ_ONLY"]' \
    -s 'config."user.roles.retrieve.strategy"=["LOAD_GROUPS_BY_MEMBER_ATTRIBUTE"]' \
    -s 'config."preserve.group.inheritance"=["false"]')
  kcadm create "user-storage/$ldap/mappers/$gm/sync?direction=fedToKeycloak" -r nad >/dev/null
  local gid
  gid=$(kcadm get groups -r nad -q search=nad-operators --fields id --format csv --noquotes | head -1)
  kcadm add-roles -r nad --gid "$gid" --rolename operator --rolename nad-access

  # Client: public, direct grant only, no refresh tokens, no offline access.
  kcadm create clients -r nad -s clientId=nad-console -s publicClient=true \
    -s directAccessGrantsEnabled=true -s standardFlowEnabled=false \
    -s 'attributes."use.refresh.tokens"=false' -s 'optionalClientScopes=[]' >/dev/null

  # Flow: X.509 card check, then deny anyone without nad-access (no default role).
  kcadm create authentication/flows -r nad -s alias=nad-card -s providerId=basic-flow \
    -s topLevel=true -s builtIn=false >/dev/null
  kcadm create authentication/flows/nad-card/executions/execution -r nad -s provider=direct-grant-auth-x509-username >/dev/null
  kcadm create authentication/flows/nad-card/executions/flow -r nad -s alias=nad-card-gate -s type=basic-flow >/dev/null
  kcadm create authentication/flows/nad-card-gate/executions/execution -r nad -s provider=conditional-user-role >/dev/null
  kcadm create authentication/flows/nad-card-gate/executions/execution -r nad -s provider=deny-access-authenticator >/dev/null
  local ex
  ex=$(kcadm get authentication/flows/nad-card/executions -r nad)
  set_req() { # displayName-substring requirement
    local id
    id=$(echo "$ex" | python3 -c "import json,sys;print(next(e['id'] for e in json.load(sys.stdin) if '$1' in (e.get('displayName','')+e.get('providerId',''))))")
    kcadm update authentication/flows/nad-card/executions -r nad -b "{\"id\":\"$id\",\"requirement\":\"$2\"}" >/dev/null
    echo "$id"
  }
  local x509 cond
  x509=$(set_req direct-grant-auth-x509-username REQUIRED)
  set_req nad-card-gate CONDITIONAL >/dev/null
  cond=$(set_req conditional-user-role REQUIRED)
  local gate deny order want
  deny=$(set_req deny-access-authenticator REQUIRED)
  gate=$(echo "$ex" | python3 -c "import json,sys;print(next(e['id'] for e in json.load(sys.stdin) if e.get('displayName')=='nad-card-gate'))")
  # Order is a security rule, not a detail: the card must name the user BEFORE the role gate
  # runs, or the gate has no user to check and is skipped. Keycloak on PostgreSQL does not keep
  # creation order, so set it explicitly, then read it back and stop if it is wrong.
  set_prio() { kcadm update authentication/flows/nad-card/executions -r nad -b "{\"id\":\"$1\",\"requirement\":\"$2\",\"priority\":$3}" >/dev/null; }
  set_prio "$x509" REQUIRED 10
  set_prio "$gate" CONDITIONAL 20
  set_prio "$cond" REQUIRED 10
  set_prio "$deny" REQUIRED 20
  order=$(kcadm get authentication/flows/nad-card/executions -r nad | python3 -c "import json,sys;print(' > '.join(str(e['level'])+':'+(e.get('providerId') or e.get('displayName')) for e in json.load(sys.stdin)))")
  want="0:direct-grant-auth-x509-username > 0:nad-card-gate > 1:conditional-user-role > 1:deny-access-authenticator"
  if [ "$order" != "$want" ]; then
    echo "card flow order is wrong: $order" >&2; exit 1
  fi
  kcadm create "authentication/executions/$cond/config" -r nad -s alias=no-nad-role \
    -s 'config={"condUserRole":"nad-access","negate":"true"}' >/dev/null
  # Pin the card issuer to the FreeIPA CA (Keycloak's own check, behind the gateway's): even if
  # the truststore ever holds another CA, only FreeIPA-issued cards are accepted.
  local ca_dn
  ca_dn=$(openssl x509 -in "$WORK/ipa-ca.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')
  echo "card issuer pinned to: $ca_dn"
  kcadm create "authentication/executions/$x509/config" -r nad -s alias=nad-x509 -s 'config={
    "x509-cert-auth.casubjectdn":"'"$ca_dn"'",
    "x509-cert-auth.mapping-source-selection":"Match SubjectDN using regular expression",
    "x509-cert-auth.regular-expression":"CN=(.*?)(?:,|$)",
    "x509-cert-auth.mapper-selection":"Username or Email",
    "x509-cert-auth.timestamp-validation-enabled":"true",
    "x509-cert-auth.crl-checking-enabled":"false",
    "x509-cert-auth.ocsp-checking-enabled":"true",
    "x509-cert-auth.ocsp-fail-open":"false",
    "x509-cert-auth.ocsp-responder-uri":"http://ipa-ca.'$DOMAIN'/ca/ocsp",
    "x509-cert-auth.extendedkeyusage":"1.3.6.1.5.5.7.3.2"}' >/dev/null
  local cid
  cid=$(kcadm get clients -r nad -q clientId=nad-console --fields id --format csv --noquotes)
  # The token must carry the user's roles: give the client the standard "roles" scope (and
  # "basic" for the subject), nothing else.
  for sc in roles basic; do
    local sid
    sid=$(kcadm get client-scopes -r nad | python3 -c "import json,sys;print(next((c['id'] for c in json.load(sys.stdin) if c['name']=='$sc'),''))")
    [ -n "$sid" ] && kcadm update "clients/$cid/default-client-scopes/$sid" -r nad
  done
  local flow
  flow=$(kcadm get authentication/flows -r nad | python3 -c "import json,sys;print(next(f['id'] for f in json.load(sys.stdin) if f['alias']=='nad-card'))")
  kcadm update "clients/$cid" -r nad -s "authenticationFlowBindingOverrides.direct_grant=$flow"
}

# ---------------------------------------------------------------- 4. sign in ------------
# Asks for a token with a client certificate. Card keys stay on the card: openssl uses the pkcs11
# provider, and the HTTP request goes through s_client so no tool needs the key as a file.
token_with() { # cert-file key-uri-or-file -> prints HTTP response body
  local body="grant_type=password&client_id=nad-console"
  local req
  req=$(printf 'POST /realms/nad/protocol/openid-connect/token HTTP/1.1\r\nHost: localhost:8443\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' "${#body}" "$body")
  printf '%s' "$req" | OPENSSL_CONF="$WORK/openssl-pkcs11.cnf" timeout 20 openssl s_client -quiet \
    -provider pkcs11 -provider default -connect localhost:8443 -servername localhost \
    -CAfile "$WORK/kc.pem" -cert "$1" -key "$2" 2>/dev/null | sed -n '/^\r\{0,1\}$/,$p' | tr -d '\r' | tail -n +2 || true
}
# One line saying why a request got no token: an OAuth error, an HTML page title, or nothing.
why() { python3 -c "
import json,re,sys
t=sys.stdin.read()
try: j=json.loads(t); print('oauth', j.get('error'), j.get('error_description',''))
except Exception:
    m=re.search(r'<title>(.*?)</title>',t,re.S); print('html' if m else 'no-response', (m.group(1).strip() if m else t[:80]).replace(chr(10),' '))
"; }
card_key() { echo "pkcs11:token=card-$1;object=$1;type=private?pin-value=$CARD_PIN"; }
claims() { python3 -c "import json,sys,base64;t=json.load(sys.stdin)['access_token'].split('.')[1];t+='='*(-len(t)%4);print(json.dumps(json.loads(base64.urlsafe_b64decode(t))))"; }

check_cases() {
  # Main question: a FreeIPA card in nad-operators signs in.
  local resp
  resp=$(token_with "$WORK/op1.pem" "$(card_key op1)")
  if echo "$resp" | grep -q '"access_token"'; then
    local c; c=$(echo "$resp" | claims)
    result "card-sign-in" PASS "op1 got a token"
    echo "token claims: $(echo "$c" | python3 -c "import json,sys;c=json.load(sys.stdin);print({k:c[k] for k in ('preferred_username','scope','realm_access','azp') if k in c})")"
    local uid; uid=$(kcadm get users -r nad -q username=op1 --fields id --format csv --noquotes | head -1)
    echo "op1 effective realm roles (admin API): $(kcadm get "users/$uid/role-mappings/realm/composite" -r nad --fields name --format csv --noquotes | tr '\n' ' ')"
    echo "op1 groups (admin API): $(kcadm get "users/$uid/groups" -r nad --fields name --format csv --noquotes | tr '\n' ' ')"
    local roles; roles=$(echo "$c" | python3 -c "import json,sys;print(sorted(set(json.load(sys.stdin).get('realm_access',{}).get('roles',[]))))")
    # Expected: operator + the gate role + Keycloak's built-in default role, which must grant nothing.
    local defc; defc=$(kcadm get roles/default-roles-nad/composites -r nad --fields name --format csv --noquotes | tr '\n' ' ')
    if [ "$roles" = "['default-roles-nad', 'nad-access', 'operator']" ] && [ -z "${defc// /}" ]; then
      result "operator-role-only" PASS "$roles; default role grants nothing"
    else
      result "operator-role-only" FAIL "$roles; default role grants: $defc"
    fi
    local life; life=$(echo "$c" | python3 -c "import json,sys;c=json.load(sys.stdin);print(c['exp']-c['iat'])")
    [ "$life" -le 900 ] && result "token-15-min" PASS "${life}s" || result "token-15-min" FAIL "${life}s"
    echo "$resp" | grep -q '"refresh_token"' && result "no-refresh-token" FAIL || result "no-refresh-token" PASS
  else
    result "card-sign-in" FAIL "$(echo "$resp" | why)"
  fi

  # Refusals.
  expect_denied() { # case cert key
    local r; r=$(token_with "$2" "$3")
    if echo "$r" | grep -q '"access_token"'; then result "$1" FAIL "token issued"; else result "$1" PASS "$(echo "$r" | why)"; fi
  }
  expect_denied "no-nad-group-denied" "$WORK/nogroup1.pem" "$(card_key nogroup1)"
  expect_denied "other-ca-denied" "$WORK/rogue.pem" "$WORK/rogue.key"
  ipa_exec "ipa cert-revoke \$(openssl x509 -in /tmp/revoked1.pem -noout -serial | cut -d= -f2 | python3 -c 'import sys;print(int(sys.stdin.read().strip(),16))') --revocation-reason=1 >/dev/null"
  expect_denied "revoked-ocsp-denied" "$WORK/revoked1.pem" "$(card_key revoked1)"
  # Directory unreachable: fail closed (no cache, no password fallback).
  docker pause ipa >/dev/null
  expect_denied "directory-down-fails-closed" "$WORK/op1.pem" "$(card_key op1)"
  docker unpause ipa >/dev/null

  # Follow-up question: does Keycloak's server log record every attempt, even the ones it stores
  # no event for? (Its built-in "jboss-logging" event listener logs events; the X.509 authenticator
  # logs its own refusals.) One line per attempt we made: op1 ok, nogroup1, rogue, revoked1, down.
  echo "--- Keycloak log lines about sign-in attempts"
  docker logs kc 2>&1 | grep -iE "type=\"?LOGIN|x509|x\.509|certificate|ocsp|revoked|access_denied" \
    | grep -viE "Initializing|Truststore|feature|profile|listening" | cut -c1-260 | tail -40 || true

  if [ "$GATEWAY" = 1 ]; then check_gateway; fi

  # Keycloak warns on every sign-in while the card issuer is not pinned.
  if docker logs kc 2>&1 | grep -q "x509-cert-auth.casubjectdn' is empty"; then
    result "card-issuer-pinned" FAIL "Keycloak reports the card issuer is not pinned"
  else
    result "card-issuer-pinned" PASS "no warning from Keycloak"
  fi

  # Audit: Keycloak recorded the successes and failures.
  local ev
  ev=$(kcadm get events -r nad --fields type,userId,error,details --format csv --noquotes 2>/dev/null || true)
  echo "--- Keycloak events"; echo "$ev"
  echo "$ev" > "$WORK/keycloak-events.csv"
  # 1 success + 4 refusals were attempted above. Report honestly how many Keycloak recorded.
  local ok err
  ok=$(echo "$ev" | grep -c '^LOGIN,' || true); err=$(echo "$ev" | grep -c '^LOGIN_ERROR' || true)
  if [ "$ok" -ge 1 ] && [ "$err" -ge 4 ]; then
    result "events-recorded" PASS "$ok success, $err failures"
  else
    result "events-recorded" FINDING "Keycloak stored $ok success and only $err of 4 refusals as events; the build must audit every attempt itself (#115)"
  fi
}

# A-1b build checks: the gateway is the only way in, and it audited every attempt above.
check_gateway() {
  # A client with no card forges the certificate header: refused, never a token.
  local forged body r
  forged=$(python3 -c "import sys,urllib.parse;print(urllib.parse.quote(open(sys.argv[1]).read(),safe=''))" "$WORK/op1.pem")
  body="grant_type=password&client_id=nad-console"
  r=$(curl -s --max-time 10 --cacert "$WORK/kc.pem" -H "ssl-client-cert: $forged" \
        -d "$body" https://localhost:8443/realms/nad/protocol/openid-connect/token || true)
  if echo "$r" | grep -q '"access_token"'; then result "forged-header-denied" FAIL "token issued"
  else result "forged-header-denied" PASS "$(echo "$r" | why)"; fi

  # Keycloak is not reachable from outside the private network.
  if [ -z "$(docker port kc)" ] && ! curl -s --max-time 3 http://localhost:8080/ >/dev/null 2>&1; then
    result "keycloak-only-via-gateway" PASS "no published port"
  else
    result "keycloak-only-via-gateway" FAIL "$(docker port kc)"
  fi

  # One gateway audit record per attempt, in order, each valid security.audit.v1.
  docker logs gw 2>/dev/null > "$WORK/gateway-audit.jsonl"
  echo "--- gateway audit records"; cat "$WORK/gateway-audit.jsonl"
  local got
  got=$(python3 - "$WORK/gateway-audit.jsonl" <<'PY'
import json, sys
need = {"schema_version","audit_id","timestamp_utc","actor","action","resource","decision","threat_indicators","automated_response_taken"}
out = []
for line in open(sys.argv[1]):
    line = line.strip()
    if not line:
        continue
    e = json.loads(line)
    assert set(e) == need, sorted(set(e) ^ need)
    out.append(e["decision"] + ":" + (e["threat_indicators"][0] if e["threat_indicators"] else "-")
               + ":" + e["actor"]["principal_id"])
print(" ".join(out))
PY
)
  local want="ALLOW:-:op1 DENY:NO_NAD_ROLE:nogroup1 DENY:CARD_CERT_WRONG_ISSUER:op1 DENY:CARD_CERT_REVOKED:revoked1 DENY:REVOCATION_CHECK_FAILED:op1 DENY:CARD_CERT_MISSING:unknown"
  if [ "$got" = "$want" ]; then result "gateway-audits-every-attempt" PASS "6 of 6 attempts"
  else result "gateway-audits-every-attempt" FAIL "got: $got | want: $want"; fi
}

# ---------------------------------------------------------------- run -------------------
# DEPLOYED=1 (A-1c): the stack is already up, built by infra/deploy from code. Only the test
# people, their cards and the checks run here; nothing is started or configured by this script.
if [ "${DEPLOYED:-0}" = 1 ]; then
  ADMIN_PW="${NAD_IPA_ADMIN_PW:?}"; GATEWAY=1
  cp "$WORK/certs/kc.pem" "$WORK/kc.pem"
  add_test_users
  docker exec ipa cat /etc/ipa/ca.crt > "$WORK/ipa-ca.pem"
else
  start_ipa
  setup_ipa_users
fi
for u in op1 nogroup1 revoked1; do make_card $u; done
make_rogue_card
if [ "${DEPLOYED:-0}" != 1 ]; then
  start_keycloak
  configure_keycloak
  if [ "$GATEWAY" = 1 ]; then start_gateway; fi
fi
check_cases
echo; echo "== results =="; cat "$WORK/results.txt"
containers=(ipa kc); [ "$GATEWAY" = 1 ] && containers+=(gw)
docker inspect --format '{{.Config.Image}} {{.Image}}' "${containers[@]}" | tee "$WORK/images.txt"
exit $FAILED
