#!/usr/bin/env sh
# Offline tests for skills/evo-dependency-firewall/scripts/configure.sh. Uses a throwaway HOME and a stub curl:
# nothing touches the real home directory or the network. Run: sh tests/dependency-firewall/run.sh
set -u
root="$(cd "$(dirname "$0")/../.." && pwd)"
S="$root/skills/evo-dependency-firewall/scripts/configure.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/df-test.XXXXXX")"; trap 'rm -rf "$T"' EXIT
export HOME="$T/home" NPM_CONFIG_USERCONFIG="" XDG_CONFIG_HOME="$T/home/.config"; unset NPM_CONFIG_USERCONFIG PIP_CONFIG_FILE
mkdir -p "$HOME" "$T/proj" "$T/bin"
TENANT="123e4567-e89b-12d3-a456-426614174000"
EP="https://registry.eu.snyk.io/hidden/tenants/$TENANT/registry/npm/"
TOK="s3cr3t-token-value"
# stub curl: 200 when the auth on stdin carries the right token, else 401. Records nothing on argv.
cat > "$T/bin/curl" <<STUB
#!/bin/sh
in="\$(cat)"; case "\$in" in *$TOK*) printf 200 ;; *) printf 401 ;; esac
STUB
chmod +x "$T/bin/curl"; PATH="$T/bin:$PATH"
pass=0; fail=0
ok() { pass=$((pass+1)); echo "ok   $1"; }
no() { fail=$((fail+1)); echo "FAIL $1"; }
check() { if eval "$2"; then ok "$1"; else no "$1"; fi; }
cd "$T/proj" || exit 1
echo '{}' > package.json

out="$(env -u SNYK_TOKEN sh "$S" apply --scope project 2>&1)"; rc=$?
check "no endpoint -> exit 6 NEEDS endpoint" '[ $rc = 6 ] && echo "$out" | grep -q "NEEDS endpoint"'
out="$(SNYK_DF_ENDPOINT=$EP env -u SNYK_TOKEN sh "$S" apply --scope project 2>&1)"; rc=$?
check "no token -> exit 7 NEEDS token" '[ $rc = 7 ] && echo "$out" | grep -q "NEEDS token"'
out="$(SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply 2>&1)"; rc=$?
check "npm without scope -> exit 5 NEEDS scope" '[ $rc = 5 ] && echo "$out" | grep -q "NEEDS scope"'
out="$(SNYK_DF_ENDPOINT=https://evil.example.com/hidden/tenants/$TENANT/registry/npm/ SNYK_TOKEN=$TOK sh "$S" apply --scope user 2>&1)"; rc=$?
check "foreign host refused, nothing written" '[ $rc = 6 ] && [ ! -e "$HOME/.npmrc" ]'
out="$(SNYK_DF_ENDPOINT=https://u:p@registry.eu.snyk.io/hidden/tenants/$TENANT/registry/npm/ SNYK_TOKEN=$TOK sh "$S" apply --scope user 2>&1)"; rc=$?
check "URL with userinfo refused" '[ $rc = 6 ]'

out="$(SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --scope project --dry-run 2>&1)"
check "dry run writes nothing" '[ ! -e .npmrc ] && [ ! -e "$HOME/.npmrc" ]'

out="$(SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --scope project 2>&1)"; rc=$?
check "project apply ok + verified" '[ $rc = 0 ] && echo "$out" | grep -q "verify npm: ok"'
check "project .npmrc has registry, no token" 'grep -q "^registry=$EP\$" .npmrc && ! grep -q "$TOK" .npmrc'
check "user ~/.npmrc has token, mode 600" 'grep -q ":_authToken=$TOK\$" "$HOME/.npmrc" && [ "$(stat -c %a "$HOME/.npmrc" 2>/dev/null || stat -f %Lp "$HOME/.npmrc")" = 600 ]'
check "token never printed" '! echo "$out" | grep -q "$TOK"'
SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --scope project >/dev/null 2>&1
check "idempotent: one registry line, one token line" '[ "$(grep -c "^registry=" .npmrc)" = 1 ] && [ "$(grep -c "_authToken" "$HOME/.npmrc")" = 1 ]'

out="$(SNYK_TOKEN=wrong sh "$S" verify 2>&1)"; rc=$?
check "bad token -> exit 8 with a 401 message" '[ $rc = 8 ] && echo "$out" | grep -q "401"'
out="$(env -u SNYK_DF_ENDPOINT SNYK_TOKEN=$TOK sh "$S" status 2>&1)"
check "status discovers the endpoint from existing config" 'echo "$out" | grep -q "tenant=$TENANT" && echo "$out" | grep -q "token: available"'
check "status never prints the token" '! echo "$out" | grep -q "$TOK"'

printf 'always-auth=false\nregistry=https://old.example/\n' > "$HOME/.npmrc"
SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --scope user >/dev/null 2>&1
check "user scope replaces an old registry line, keeps others, makes a backup" 'grep -q "^always-auth=false" "$HOME/.npmrc" && [ "$(grep -c "^registry=" "$HOME/.npmrc")" = 1 ] && grep -q "registry=$EP" "$HOME/.npmrc" && [ -f "$HOME/.npmrc.snyk-df-backup" ]'

rm -f .npmrc "$HOME/.npmrc"
SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --scope project --token-ref env --no-verify >/dev/null 2>&1
check "token-ref env writes \${SNYK_TOKEN}, no secret" 'grep -q "_authToken=\${SNYK_TOKEN}" .npmrc && ! grep -q "$TOK" .npmrc && [ ! -e "$HOME/.npmrc" ]'

rm -f .npmrc; echo 'requests' > requirements.txt
printf '[global]\ntimeout = 60\nindex-url = https://pypi.org/simple\n' > "$T/pip.conf"
out="$(PIP_CONFIG_FILE="$T/pip.conf" SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --ecosystem pypi 2>&1)"; rc=$?
check "pypi apply ok" '[ $rc = 0 ] && grep -q "^index-url = https://registry.eu.snyk.io/hidden/tenants/$TENANT/registry/pypi/simple/\$" "$T/pip.conf" && grep -q "^timeout = 60" "$T/pip.conf"'
check "pypi: token in netrc (600), not in pip.conf" '! grep -q "$TOK" "$T/pip.conf" && grep -q "^password $TOK\$" "$HOME/.netrc" && [ "$(stat -c %a "$HOME/.netrc" 2>/dev/null || stat -f %Lp "$HOME/.netrc")" = 600 ]'
PIP_CONFIG_FILE="$T/pip.conf" SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --ecosystem pypi >/dev/null 2>&1
check "pypi idempotent netrc" '[ "$(grep -c "^machine " "$HOME/.netrc")" = 1 ]'

printf 'machine other.example\nlogin a\npassword b\n' >> "$HOME/.netrc"
PIP_CONFIG_FILE="$T/pip.conf" sh "$S" remove >/dev/null 2>&1
check "remove cleans pip.conf and netrc, keeps unrelated entries" '! grep -q hidden/tenants "$T/pip.conf" && ! grep -q "$TOK" "$HOME/.netrc" && grep -q "other.example" "$HOME/.netrc" && grep -q "^timeout = 60" "$T/pip.conf"'

SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --scope user --ecosystem npm --no-verify >/dev/null 2>&1
sh "$S" remove >/dev/null 2>&1
check "remove cleans npm lines" '! grep -q hidden/tenants "$HOME/.npmrc"'

echo "-- $pass passed, $fail failed"
[ "$fail" = 0 ]
