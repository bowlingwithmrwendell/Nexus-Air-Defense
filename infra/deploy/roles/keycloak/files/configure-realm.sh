#!/usr/bin/env bash
# A-1c: configures the "nad" realm from code (ported from the A-1b spike, which proved each step).
# Idempotent: a complete realm is left alone; a realm missing its last step (an earlier run
# stopped part-way) is deleted and rebuilt, so the result is always complete.
set -euo pipefail
kcadm() { docker exec -i kc /opt/keycloak/bin/kcadm.sh "$@"; }
kcadm config credentials --server http://localhost:8080 --realm master --user admin --password "$KC_PW" >/dev/null
# Marker: the last step below (the card flow bound to the nad-console client). Keycloak drops
# custom realm attributes, so the realm's own final setting is the proof it is complete.
NOTE="${NAD_WORK:-/tmp}/realm-check.txt"   # which way this run went; holds no secrets
if kcadm get realms/nad --fields realm >/dev/null 2>&1; then
  bound=$(kcadm get clients -r nad -q clientId=nad-console 2>/dev/null | python3 -c '
import json,sys
try: c=json.load(sys.stdin)
except Exception: c=[]
print(((c[0] if c else {}).get("authenticationFlowBindingOverrides") or {}).get("direct_grant",""))')
  if [ -n "$bound" ]; then
    echo "$(date -u +%FT%TZ) realm complete (card flow bound): left alone" >> "$NOTE"
    echo "already configured"; exit 0
  fi
  echo "$(date -u +%FT%TZ) realm incomplete (no card flow binding): rebuilt" >> "$NOTE"
  kcadm delete realms/nad
else
  echo "$(date -u +%FT%TZ) no realm: built" >> "$NOTE"
fi

  kcadm config credentials --server http://localhost:8080 --realm master --user admin --password "$KC_PW" >/dev/null
  # Realm: access tokens 15 minutes; nothing granted by default.
  kcadm create realms -s realm=nad -s enabled=true -s accessTokenLifespan=900 \
    -s eventsEnabled=true -s 'enabledEventTypes=["LOGIN","LOGIN_ERROR"]' -s eventsExpiration=86400 >/dev/null
  for r in operator nad-access; do kcadm create roles -r nad -s name=$r >/dev/null; done
  def=$(kcadm get roles/default-roles-nad -r nad --fields id --format csv --noquotes)
  for r in offline_access uma_authorization; do
    kcadm remove-roles -r nad --rid "$def" --rolename $r 2>/dev/null || true
  done
  # The default role must grant nothing at all, not even account self-service.
  kcadm remove-roles -r nad --rid "$def" --cclientid account --rolename view-profile --rolename manage-account 2>/dev/null || true

  # Directory: FreeIPA over LDAP, read-only, no cache, no import (nothing kept in Keycloak).
  ldap=$(kcadm create components -r nad -i -s name=freeipa -s providerId=ldap \
    -s providerType=org.keycloak.storage.UserStorageProvider \
    -s 'config.vendor=["rhds"]' -s 'config.connectionUrl=["ldap://ipa.'$NAD_DOMAIN'"]' \
    -s 'config.usersDn=["cn=users,cn=accounts,'$NAD_BASE_DN'"]' \
    -s 'config.bindDn=["uid=admin,cn=users,cn=accounts,'$NAD_BASE_DN'"]' \
    -s 'config.bindCredential=["'"$IPA_PW"'"]' -s 'config.authType=["simple"]' \
    -s 'config.usernameLDAPAttribute=["uid"]' -s 'config.rdnLDAPAttribute=["uid"]' \
    -s 'config.uuidLDAPAttribute=["ipaUniqueID"]' \
    -s 'config.userObjectClasses=["inetOrgPerson, organizationalPerson"]' \
    -s 'config.editMode=["READ_ONLY"]' -s 'config.cachePolicy=["NO_CACHE"]' \
    -s 'config.importEnabled=["false"]' -s 'config.searchScope=["1"]' -s 'config.enabled=["true"]')
  gm=$(kcadm create components -r nad -i -s name=groups -s providerId=group-ldap-mapper \
    -s providerType=org.keycloak.storage.ldap.mappers.LDAPStorageMapper -s parentId="$ldap" \
    -s 'config."groups.dn"=["cn=groups,cn=accounts,'$NAD_BASE_DN'"]' \
    -s 'config."group.name.ldap.attribute"=["cn"]' -s 'config."group.object.classes"=["groupOfNames"]' \
    -s 'config."membership.ldap.attribute"=["member"]' -s 'config."membership.attribute.type"=["DN"]' \
    -s 'config."membership.user.ldap.attribute"=["uid"]' -s 'config.mode=["READ_ONLY"]' \
    -s 'config."user.roles.retrieve.strategy"=["LOAD_GROUPS_BY_MEMBER_ATTRIBUTE"]' \
    -s 'config."preserve.group.inheritance"=["false"]')
  kcadm create "user-storage/$ldap/mappers/$gm/sync?direction=fedToKeycloak" -r nad >/dev/null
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
  ex=$(kcadm get authentication/flows/nad-card/executions -r nad)
  set_req() { # displayName-substring requirement
    id=$(echo "$ex" | python3 -c "import json,sys;print(next(e['id'] for e in json.load(sys.stdin) if '$1' in (e.get('displayName','')+e.get('providerId',''))))")
    kcadm update authentication/flows/nad-card/executions -r nad -b "{\"id\":\"$id\",\"requirement\":\"$2\"}" >/dev/null
    echo "$id"
  }
  x509=$(set_req direct-grant-auth-x509-username REQUIRED)
  set_req nad-card-gate CONDITIONAL >/dev/null
  cond=$(set_req conditional-user-role REQUIRED)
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
  ca_dn=$(openssl x509 -in "$NAD_CA_PEM" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')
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
    "x509-cert-auth.ocsp-responder-uri":"http://ipa-ca.'$NAD_DOMAIN'/ca/ocsp",
    "x509-cert-auth.extendedkeyusage":"1.3.6.1.5.5.7.3.2"}' >/dev/null
  cid=$(kcadm get clients -r nad -q clientId=nad-console --fields id --format csv --noquotes)
  # The token must carry the user's roles: give the client the standard "roles" scope (and
  # "basic" for the subject), nothing else.
  for sc in roles basic; do
    sid=$(kcadm get client-scopes -r nad | python3 -c "import json,sys;print(next((c['id'] for c in json.load(sys.stdin) if c['name']=='$sc'),''))")
    [ -n "$sid" ] && kcadm update "clients/$cid/default-client-scopes/$sid" -r nad
  done
  flow=$(kcadm get authentication/flows -r nad | python3 -c "import json,sys;print(next(f['id'] for f in json.load(sys.stdin) if f['alias']=='nad-card'))")
  kcadm update "clients/$cid" -r nad -s "authenticationFlowBindingOverrides.direct_grant=$flow"
echo configured
