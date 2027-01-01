#!/usr/bin/env bash
# Checks a running AxionDNS: answers from the sample zone, /healthz and /metrics.
# Usage: scripts/smoke-test.sh [DNS_PORT] [HTTP_PORT] [--dnssec]
#   --dnssec also resolves real names from the root and checks DNSSEC validation (needs internet).
set -euo pipefail
DNS_PORT=${1:-1053}
HTTP_PORT=${2:-8053}
DNSSEC=${3:-}
fail() { echo "FAIL: $*" >&2; exit 1; }

for _ in $(seq 1 100); do
  curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz" >/dev/null || fail "/healthz did not answer"

dig() { command dig -p "$DNS_PORT" @127.0.0.1 +time=5 +tries=2 "$@"; }

answer=$(dig +short www.example.test A)
[ "$answer" = "192.0.2.80" ] || fail "www.example.test A: got '$answer'"
dig www.example.test AAAA | grep -q "flags: qr aa" || fail "AAAA answer not authoritative"
dig nope.example.test A | grep -q "status: NXDOMAIN" || fail "expected NXDOMAIN"
dig +tcp +short api.example.test A | sort | tr '\n' ' ' | grep -q "192.0.2.81 192.0.2.82" || fail "TCP answer"
echo "ok: authoritative answers over UDP and TCP"

if [ "$DNSSEC" = "--dnssec" ]; then
  signed=$(dig +dnssec cloudflare.com A)
  echo "$signed" | grep -q "status: NOERROR" || fail "cloudflare.com: $signed"
  echo "$signed" | grep -E "^;; flags:" | grep -q " ad" || fail "cloudflare.com was not validated (no AD flag)"
  dig dnssec-failed.org A | grep -q "status: SERVFAIL" || fail "dnssec-failed.org should be SERVFAIL (bogus)"
  echo "ok: DNSSEC secure answer has AD, bogus answer is SERVFAIL"
fi

metrics=$(curl -fsS "http://127.0.0.1:$HTTP_PORT/metrics")
echo "$metrics" | grep -q '^axion_queries_total{protocol="udp"}' || fail "/metrics has no query counter"
echo "$metrics" | grep -q '^axion_build_info' || fail "/metrics has no build info"
if [ "$DNSSEC" = "--dnssec" ]; then
  echo "$metrics" | grep -Eq '^axion_dnssec_validations_total\{result="bogus"\} [1-9]' || fail "bogus validation not counted"
fi
curl -fsS "http://127.0.0.1:$HTTP_PORT/" | grep -q "<title>Axion dashboard</title>" || fail "dashboard page"
echo "ok: /healthz, /metrics and the dashboard"
