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
EP="https://registry.eu.snyk.io/hidden/tenants/$TENANT/registry/npm_portable/"
TOK="s3cr3t-token-value"
# stub curl: the auth header arrives on stdin (never argv). The tenants API lists two tenants for the right token.
T1="aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"; T2="bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
cat > "$T/bin/curl" <<STUB
#!/bin/sh
in="\$(cat)"; for a; do last="\$a"; done
echo "\$last" >> "$T/curl-urls"
case "\$last" in
  */rest/tenants*) case "\$in" in *"token $TOK"*) printf '{"data":[{"id":"$T1","type":"tenant","attributes":{"name":"Acme"}},{"id":"$T2","type":"tenant","attributes":{"name":"Other"}}]}\n200' ;; *) printf '\n401' ;; esac ;;
  *) case "\$in" in *$TOK*) printf 200 ;; *) printf 401 ;; esac ;;
esac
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
check "npm without --scope defaults to project: no question" '[ $rc = 0 ] && grep -q "^registry=" .npmrc && ! grep -q "^registry=" "$HOME/.npmrc" 2>/dev/null'
check "default scope: token line in ~/.npmrc, none in the project" 'grep -q ":_authToken=$TOK\$" "$HOME/.npmrc" && ! grep -q "$TOK" .npmrc'
rm -f .npmrc "$HOME/.npmrc"
out="$(SNYK_DF_ENDPOINT=https://evil.example.com/hidden/tenants/$TENANT/registry/npm_portable/ SNYK_TOKEN=$TOK sh "$S" apply --scope user 2>&1)"; rc=$?
check "foreign host refused, nothing written" '[ $rc = 6 ] && [ ! -e "$HOME/.npmrc" ]'
out="$(SNYK_DF_ENDPOINT=https://u:p@registry.eu.snyk.io/hidden/tenants/$TENANT/registry/npm_portable/ SNYK_TOKEN=$TOK sh "$S" apply --scope user 2>&1)"; rc=$?
check "URL with userinfo refused" '[ $rc = 6 ]'

out="$(SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --scope project --dry-run 2>&1)"
check "dry run writes nothing" '[ ! -e .npmrc ] && [ ! -e "$HOME/.npmrc" ]'

out="$(SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --scope project 2>&1)"; rc=$?
check "project apply ok + verified" '[ $rc = 0 ] && echo "$out" | grep -q "verify npm: ok"'
check "project .npmrc has registry, no always-auth (npm warns), no token" 'grep -q "^registry=$EP\$" .npmrc && ! grep -q "^always-auth" .npmrc && ! grep -q "$TOK" .npmrc'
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
check "user scope replaces an old registry line, keeps others, makes no backup file" 'grep -q "^always-auth=false" "$HOME/.npmrc" && ! grep -q "^always-auth=true" "$HOME/.npmrc" && [ "$(grep -c "^registry=" "$HOME/.npmrc")" = 1 ] && grep -q "registry=$EP" "$HOME/.npmrc" && [ ! -e "$HOME/.npmrc.snyk-df-backup" ]'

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

printf 'registry=%s\nalways-auth=true\n' "$EP" > .npmrc
SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --no-verify >/dev/null 2>&1
check "re-running removes an always-auth=true an earlier version wrote" '! grep -q "^always-auth" .npmrc'
SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --always-auth --no-verify >/dev/null 2>&1
check "--always-auth writes it on request" 'grep -q "^always-auth=true$" .npmrc'
rm -f .npmrc "$HOME/.npmrc"

# --- tenant discovery (no pasted endpoint) ---
rm -f .npmrc "$HOME/.npmrc" requirements.txt; rm -rf "$HOME/Library" "$HOME/.config/pip"; : > "$T/curl-urls"
out="$(env -u SNYK_DF_ENDPOINT SNYK_TOKEN=$TOK sh "$S" apply --scope project 2>&1)"; rc=$?
check "no endpoint: first tenant from the API, host assumed" '[ $rc = 0 ] && grep -q "^registry=https://api.snyk.io/hidden/tenants/$T1/registry/npm_portable/\$" .npmrc && echo "$out" | grep -q "Acme" && echo "$out" | grep -q "first of 2" && echo "$out" | grep -q "assumed"'
check "tenants API called on the API host with a version" 'grep -q "^https://api.snyk.io/rest/tenants?version=2025-11-05\$" "$T/curl-urls"'
check "token not in any curl argument" '! grep -q "$TOK" "$T/curl-urls"'
rm -f .npmrc "$HOME/.npmrc"
out="$(env -u SNYK_DF_ENDPOINT SNYK_TENANT_ID=$T2 SNYK_TOKEN=$TOK sh "$S" apply --scope project 2>&1)"
check "SNYK_TENANT_ID wins over the API" 'grep -q "tenants/$T2/" .npmrc'
printf 'registry=%s\n' "$EP" > .npmrc
env -u SNYK_DF_ENDPOINT SNYK_TENANT_ID=$T1 SNYK_TOKEN=$TOK sh "$S" apply --scope project >/dev/null 2>&1
check "explicit tenant wins over existing config" 'grep -q "tenants/$T1/" .npmrc'
rm -f .npmrc "$HOME/.npmrc"
env -u SNYK_DF_ENDPOINT SNYK_API_URL=https://api.eu.snyk.io SNYK_TOKEN=$TOK sh "$S" apply --scope project --tenant $T2 >/dev/null 2>&1
check "region host from SNYK_API_URL, --tenant wins" 'grep -q "^registry=https://api.eu.snyk.io/hidden/tenants/$T2/" .npmrc'
rm -f .npmrc "$HOME/.npmrc"
out="$(env -u SNYK_DF_ENDPOINT SNYK_TOKEN=wrong sh "$S" apply --scope project 2>&1)"; rc=$?
check "tenants API rejects the token -> asks for the endpoint (6)" '[ $rc = 6 ] && [ ! -e .npmrc ]'
out="$(env -u SNYK_DF_ENDPOINT SNYK_TENANT_ID=not-a-uuid SNYK_TOKEN=$TOK sh "$S" apply --scope project 2>&1)"; rc=$?
check "bad tenant id refused" '[ $rc = 6 ]'

# --- go (stub go binary) and nuget ---
cat > "$T/bin/go" <<GOSTUB
#!/bin/sh
f="$T/goenv"
case "\$1 \$2" in
  "env -w") printf '%s\n' "\${3#GOPROXY=}" > "\$f" ;;
  "env -u") rm -f "\$f" ;;
  "env GOPROXY") cat "\$f" 2>/dev/null ;;
esac
GOSTUB
chmod +x "$T/bin/go"
rm -f .npmrc "$HOME/.npmrc" "$HOME/.netrc"; rm -rf "$HOME/.nuget"; : > go.mod; : > App.csproj
out="$(SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --ecosystem go,nuget 2>&1)"; rc=$?
check "go + nuget apply ok and verified" '[ $rc = 0 ] && echo "$out" | grep -q "verify go: ok" && echo "$out" | grep -q "verify nuget: ok"'
check "GOPROXY has no trailing slash and ,direct" '[ "$(cat "$T/goenv")" = "https://registry.eu.snyk.io/hidden/tenants/$TENANT/registry/golang,direct" ]'
check "go token in netrc, not in GOPROXY" '! grep -q "$TOK" "$T/goenv" && grep -q "^password $TOK\$" "$HOME/.netrc"'
NC="$HOME/.nuget/NuGet/NuGet.Config"
check "NuGet.Config keeps the nuget.org name, has the token, mode 600" 'grep -q "<add key=\"nuget.org\" value=\"https://registry.eu.snyk.io/hidden/tenants/$TENANT/registry/nuget/v3/index.json\"" "$NC" && grep -q "ClearTextPassword\" value=\"$TOK\"" "$NC" && [ "$(stat -c %a "$NC" 2>/dev/null || stat -f %Lp "$NC")" = 600 ]'
check "nuget token not printed" '! echo "$out" | grep -q "$TOK"'
SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --ecosystem nuget --no-verify >/dev/null 2>&1
check "nuget idempotent (one config)" '[ "$(grep -c "<clear />" "$NC")" = 1 ]'
sh "$S" remove >/dev/null 2>&1
check "remove deletes our NuGet.Config and resets GOPROXY" '[ ! -e "$NC" ] && [ ! -e "$T/goenv" ] && ! grep -q "$TOK" "$HOME/.netrc" 2>/dev/null'
mkdir -p "$(dirname "$NC")"; printf '<configuration><!-- mine --></configuration>\n' > "$NC"
out="$(SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --ecosystem nuget --no-verify 2>&1)"
check "an existing foreign NuGet.Config is left alone" 'grep -q "mine" "$NC" && ! grep -q "$TOK" "$NC" && echo "$out" | grep -q "left alone"'

# --- static ecosystem detection ---
D="$T/det"; mkdir -p "$D" && cd "$D" || exit 1
for pair in "yarn.lock:npm" "uv.lock:pypi" "poetry.lock:pypi" "go.work:go" "App.csproj:nuget"; do
  rm -f ./* 2>/dev/null; : > "${pair%%:*}"
  check "detects ${pair#*:} from ${pair%%:*}" 'sh "$S" status 2>&1 | grep -q "detected ecosystems: ${pair#*:}\$"'
done
rm -f ./*; : > package.json; : > go.mod
check "several ecosystems are all listed" 'sh "$S" status 2>&1 | grep -q "detected ecosystems: npm,go"'
rm -f ./*
check "empty dir: status says none" 'sh "$S" status 2>&1 | grep -q "detected ecosystems: none\$"'
check "empty dir -> exit 4 NEEDS ecosystem" 'SNYK_DF_ENDPOINT=$EP SNYK_TOKEN=$TOK sh "$S" apply --scope user >/dev/null 2>&1; [ $? = 4 ]'
cd "$T/proj" || exit 1
check "a fresh project apply leaves no backup file" '[ -z "$(ls -A | grep snyk-df-backup)" ]'
# --- preflight ---
P="$root/skills/evo-dependency-firewall/scripts/preflight.sh"
out="$(SNYK_TOKEN=$TOK sh "$P" --ecosystem npm 2>&1 </dev/null)"; rc=$?
check "preflight ready with a token, reachable host and a writable home" '[ $rc = 0 ] && echo "$out" | tail -1 | grep -q "preflight: ready"'
if [ "$(id -u)" != 0 ]; then
  mkdir -p "$T/ro" && chmod 555 "$T/ro"
  out="$(HOME="$T/ro" SNYK_TOKEN=$TOK sh "$P" --ecosystem npm,pypi 2>&1 </dev/null)"; rc=$?
  check "preflight blocked with needs-writes when the home is read-only (exit 0)" '[ $rc = 0 ] && echo "$out" | grep -q "^needs-writes: .*/ro/.npmrc" && echo "$out" | tail -1 | grep -q "preflight: blocked"'
  HOME="$T/ro" SNYK_TOKEN=$TOK sh "$P" --ecosystem npm --strict >/dev/null 2>&1 </dev/null; rc=$?
  check "preflight --strict exits 3 when blocked" '[ $rc = 3 ]'
  chmod 755 "$T/ro"
fi
check "preflight prints the detected ecosystems and token lines" 'echo "$out" | grep -q "^info:    token:" && echo "$out" | grep -q "^info:    detected ecosystems:"'

# --- token from the Snyk CLI (the path that broke bash 3.2): a fake snyk that answers `config get api` ---
cat > "$T/bin/snyk" <<SNYKSTUB
#!/bin/sh
[ "\$1 \$2 \$3" = "config get api" ] && printf '%s' "$TOK"
SNYKSTUB
chmod +x "$T/bin/snyk"
out="$(env -u SNYK_TOKEN -u SNYK_PAT SNYK_DF_ENDPOINT=$EP sh "$S" status --snyk-bin "$T/bin/snyk" 2>&1 </dev/null)"
check "token read from snyk config get api" 'echo "$out" | grep -q "token: available (from the Snyk CLI" && ! echo "$out" | grep -q "$TOK"'
printf '#!/bin/sh\necho "ERROR: not logged in"\necho more\n' > "$T/bin/snyk-bad"; chmod +x "$T/bin/snyk-bad"
out="$(env -u SNYK_TOKEN -u SNYK_PAT sh "$S" status --snyk-bin "$T/bin/snyk-bad" 2>&1 </dev/null)"
check "an error block from snyk is never taken for a token" 'echo "$out" | grep -q "token: none"'
rm -f .npmrc "$HOME/.npmrc"
env -u SNYK_TOKEN -u SNYK_PAT SNYK_DF_ENDPOINT=$EP sh "$S" apply --snyk-bin "$T/bin/snyk" --no-verify >/dev/null 2>&1
check "apply with a CLI-stored token writes the project and user files" 'grep -q "^registry=" .npmrc && grep -q ":_authToken=$TOK\$" "$HOME/.npmrc"'

echo "-- $pass passed, $fail failed"
[ "$fail" = 0 ]
