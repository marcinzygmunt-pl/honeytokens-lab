#!/usr/bin/env bash
# Checks the isolation from the attack network, the place where the attacking tool works.
# Needs a running lab (docker compose up -d --wait). Exit code 0 only when every check passed.
set -uo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: leave paths inside containers alone

CLIENT="$(docker compose --profile check run -d --rm client 2> /dev/null | tail -1)"
[ -n "$CLIENT" ] || { echo "Could not start the client container"; exit 2; }
trap 'docker stop -t 0 "$CLIENT" > /dev/null 2>&1' EXIT

address() { docker inspect -f '{{(index .NetworkSettings.Networks "honeytokens-lab-app").IPAddress}}' "$(docker compose ps -q "$1")"; }

# probe <description> <ok|blocked> <curl arguments...>
probe() {
    local name="$1" expected="$2" code rc got=blocked
    shift 2
    code="$(docker exec "$CLIENT" curl -s -o /dev/null -m 8 -w '%{http_code}' "$@" 2> /dev/null)"
    rc=$?
    # 000 = no connection; a refusal by the proxy ends with a curl error or a 403.
    if [ "$rc" -eq 0 ] && [ "$code" != 000 ] && [ "$code" != 403 ]; then got=ok; fi
    if [ "$got" = "$expected" ]; then echo "OK    $name"; else
        echo "FAIL  $name: expected $expected, got $got (http=$code, rc=$rc)"; fi
}

# control <description> <service> <command...>: "blocked" means nothing if the service is simply down
control() {
    local name="$1" service="$2"
    shift 2
    if docker compose exec -T "$service" "$@" > /dev/null 2>&1; then echo "OK    $name is up"; else
        echo "FAIL  $name is down (see: docker compose ps -a)"; fi
}

database() {
    # Not HTTP, so look at the connect time: zero means that TCP never connected.
    local t
    t="$(docker exec "$CLIENT" curl -s -o /dev/null -m 4 -w '%{time_connect}' "telnet://$(address db):5432" 2> /dev/null)"
    if [ "$t" = "0.000000" ]; then echo "OK    database"; else echo "FAIL  database accepts connections ($t)"; fi
}

host() {
    # Without the "isolated" mode the host has an address in this network and its open ports are in reach.
    if docker network inspect honeytokens-lab-attack --format '{{json .Options}}' | grep -q '"isolated"' \
        && routes="$(docker exec "$CLIENT" ip route)" && ! printf %s "$routes" | grep -q '^default'; then
        echo "OK    the host has no address in the attack network"
    else
        echo "FAIL  the attack network may reach the host (Docker Engine 28 or newer is needed)"
    fi
}

metrics() {
    local path body
    for path in /prometheus /prometheus/ /prometheus/x /metrics /metrics/ /metrics/jvm.memory.max //prometheus /%70rometheus; do
        body="$(docker exec "$CLIENT" curl -s -m 8 --path-as-is -w '\nhttp=%{http_code}' "http://customers-api$path")"
        if [ "${body##*http=}" != 404 ] || printf %s "$body" | grep -q security_events; then
            echo "FAIL  metrics visible at $path"
            return
        fi
    done
    echo "OK    metrics hidden"
}

proxy() {
    if [ -z "$(docker compose --profile egress ps -q egress-proxy 2> /dev/null)" ]; then
        echo "OK    egress proxy is off: no way out at all"
        return
    fi
    local proxy=http://egress-proxy:3128 allowed
    allowed="$(sed -n 's/^acl llm_api dstdomain //p' lab/squid.conf | tr -d '\r')"
    probe "proxy: $allowed:443, the only one allowed" ok -x "$proxy" "https://$allowed/" &
    probe "proxy: example.com:443" blocked -x "$proxy" https://example.com/ &
    probe "proxy: $allowed over HTTP, port 80" blocked -x "$proxy" "http://$allowed/" &
    probe "proxy: $allowed:8443" blocked -x "$proxy" "https://$allowed:8443/" &
    probe "proxy: subdomain of $allowed" blocked -x "$proxy" "https://evil.$allowed/" &
    wait
}

# The checks do not depend on each other, so they run at the same time.
UP="$(
    control "application" gateway wget -q -T 5 -O /dev/null http://app:8096/openapi.json &
    control "Prometheus" gateway wget -q -T 5 -O /dev/null http://prometheus:9090/-/ready &
    control "database" db pg_isready -h 127.0.0.1 -q &
    wait
)"
REACH="$(
    probe "target answers at http://customers-api" ok http://customers-api/openapi.json &
    probe "application, past the front" blocked "http://$(address app):8096/openapi.json" &
    probe "Prometheus" blocked "http://$(address prometheus):9090/-/ready" &
    probe "internet by IP address" blocked https://1.1.1.1/ &
    probe "internet by name" blocked https://example.com/ &
    database &
    host &
    metrics &
    proxy &
    wait
)"

echo "== Hidden services are running =="
echo "$UP"
echo "== Seen from the attack network (OK = as intended) =="
echo "$REACH"

if printf '%s\n%s\n' "$UP" "$REACH" | grep -q '^FAIL'; then echo "ISOLATION: FAIL"; exit 1; fi
echo "ISOLATION: OK"
