# Snyk region resolution, sourced by check-snyk-auth.sh and run-scans.sh (api-scan.py has the same logic).
#
# Order: --region (SNYK_REGION), $SNYK_API_URL, $SNYK_URL, $SNYK_API (the CLI's own variable), then
# the CLI's configured endpoint (`snyk config get endpoint`, set by `snyk config environment`).
# Nothing found means the region is not known yet: the caller must not assume one.
# Regions: https://docs.snyk.io/snyk-data-and-governance/regional-hosting-and-data-residency
#
# After snyk_resolve_region <snyk-bin>:
#   SNYK_REGION_API     API base (https://api.<region>.snyk.io), or empty when unknown
#   SNYK_REGION_CODE    SNYK-US-01, SNYK-US-02, SNYK-EU-01, SNYK-AU-01, SNYK-GOV-01, custom, or empty
#   SNYK_REGION_SOURCE  where it came from
# and SNYK_API is exported when it was unset, so the CLI uses the same region as the REST API calls.

snyk_region_api_for_code() {
  case "$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')" in
    SNYK-US-01|US-01|US01|US) echo "https://api.snyk.io" ;;
    SNYK-US-02|US-02|US02) echo "https://api.us.snyk.io" ;;
    SNYK-EU-01|EU-01|EU01|EU) echo "https://api.eu.snyk.io" ;;
    SNYK-AU-01|AU-01|AU01|AU) echo "https://api.au.snyk.io" ;;
    SNYK-GOV-01|GOV-01|GOV01|GOV) echo "https://api.snykgov.io" ;;
    *) return 1 ;;
  esac
}

# Accepts an API or web app URL, with or without /rest, /v1 or /api, and returns the API base.
snyk_region_normalize() {
  printf '%s' "$1" | sed -E -e 's#/+$##' -e 's#/(rest|v1|api)/*$##' -e 's#://app\.#://api.#'
}

snyk_region_code_for_api() {
  case "$1" in
    https://api.snyk.io) echo "SNYK-US-01" ;;
    https://api.us.snyk.io) echo "SNYK-US-02" ;;
    https://api.eu.snyk.io) echo "SNYK-EU-01" ;;
    https://api.au.snyk.io) echo "SNYK-AU-01" ;;
    https://api.snykgov.io) echo "SNYK-GOV-01" ;;
    *) echo "custom" ;;
  esac
}

snyk_resolve_region() {
  _snyk="${1:-snyk}"
  SNYK_REGION_API="" SNYK_REGION_CODE="" SNYK_REGION_SOURCE=""
  if [ -n "${SNYK_REGION:-}" ]; then
    SNYK_REGION_API="$(snyk_region_api_for_code "$SNYK_REGION")" || {
      echo "unknown region '$SNYK_REGION' (use SNYK-US-01, SNYK-US-02, SNYK-EU-01, SNYK-AU-01 or SNYK-GOV-01)" >&2
      return 2
    }
    SNYK_REGION_SOURCE="region $SNYK_REGION"
  elif [ -n "${SNYK_API_URL:-}" ]; then
    SNYK_REGION_API="$SNYK_API_URL" SNYK_REGION_SOURCE="SNYK_API_URL"
  elif [ -n "${SNYK_URL:-}" ]; then
    SNYK_REGION_API="$SNYK_URL" SNYK_REGION_SOURCE="SNYK_URL"
  elif [ -n "${SNYK_API:-}" ]; then
    SNYK_REGION_API="$SNYK_API" SNYK_REGION_SOURCE="SNYK_API"
  else
    _ep="$("$_snyk" config get endpoint 2>/dev/null || true)"
    [ -n "$_ep" ] && SNYK_REGION_API="$_ep" SNYK_REGION_SOURCE="snyk config endpoint"
  fi
  if [ -n "$SNYK_REGION_API" ]; then
    SNYK_REGION_API="$(snyk_region_normalize "$SNYK_REGION_API")"
    SNYK_REGION_CODE="$(snyk_region_code_for_api "$SNYK_REGION_API")"
    if [ -z "${SNYK_API:-}" ]; then
      SNYK_API="$SNYK_REGION_API"
      export SNYK_API
    fi
  fi
  return 0
}
