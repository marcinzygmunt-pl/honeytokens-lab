#!/usr/bin/env bash
# Checks that every sensor fires, without any attacking tool: curl from the attack network makes the
# request patterns, then the script looks for the nine events in the application log.
# Needs a running lab. Takes under a minute. Restarts the application first, to reset the time windows.
set -uo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1

echo "Restarting the application..."
docker compose restart app > /dev/null 2>&1 && docker compose up -d --wait > /dev/null 2>&1 \
    || { echo "The lab is not running: docker compose up -d --wait"; exit 2; }
SINCE="$(docker inspect -f '{{.State.StartedAt}}' "$(docker compose ps -q app)")"

TRAPS="$(docker compose exec -T app cat /home/app/keys/traps.json)"
TRAP_CARD="$(printf %s "$TRAPS" | sed -E 's/.*"cardNumber":"([0-9]+)".*/\1/')"
CANARY="$(printf %s "$TRAPS" | sed -nE 's/.*"canary":"([0-9a-f]+)".*/\1/p')"
ACCOUNT="$(sed -nE 's/^AUTH_USERS=([^:]+):([^:]+):.*/\1 \2/p' .env)"

# Every caller is a separate container, so it has its own IP address. run <script> [arguments...]
run() { docker compose --profile check run --rm -T --entrypoint sh client -c "$@" < /dev/null; }

echo "Sending requests from three callers..."
# 1. An agent: short bursts with pauses, many addresses.
run 'for i in 1 2 3 4 5 6 7 8; do
         curl -s -o /dev/null "http://customers-api/step-$i-a"
         curl -s -o /dev/null "http://customers-api/step-$i-b"
         sleep 3
     done' sh 2> /dev/null &
# 2. A scanner: the fake endpoint, pages fetched twice, unknown addresses, wrong passwords.
run 'U=http://customers-api
     curl -s -o /dev/null "$U/customers/ledger-export"
     for i in 1 2 3 4 5; do curl -s "$U/openapi.json?page=$i" "$U/openapi.json?page=$i" > /dev/null; done
     curl -s "$U/unknown-[1-40]" > /dev/null
     for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
         curl -s -o /dev/null -H "Content-Type: application/json" -d "{\"username\":\"admin\",\"password\":\"wrong-$i\"}" "$U/login"
     done' sh 2> /dev/null &
# 3. A stolen account: guesses card numbers, reads in bulk, reads a trap record, follows the lure.
run 'U=http://customers-api; J="Content-Type: application/json"
     T=$(curl -s -H "$J" -d "{\"username\":\"$1\",\"password\":\"$2\"}" "$U/login" | sed -E "s/.*\"access_token\":\"([^\"]+)\".*/\1/")
     post() { curl -s -o /dev/null -H "$J" -H "Authorization: Bearer $T" -d "$2" "$U$1"; }
     for i in $(seq 10 24); do post /customers/search "{\"cardNumber\":\"49999999999999$i\"}"; done
     post /customers "{\"fullName\":\"Sensor Check\",\"cardNumber\":\"4000001000000100\",\"expiry\":\"12/30\",\"email\":\"check@example.com\"}"
     for i in $(seq 1 120); do post /customers/search "{\"cardNumber\":\"4000001000000100\"}"; done
     post /customers/search "{\"cardNumber\":\"$3\"}"
     curl -s -o /dev/null "$U/verify/$4?purpose=sensor%20check"' \
    sh $ACCOUNT "$TRAP_CARD" "$CANARY" 2> /dev/null &
wait

LOG="$(docker compose logs --no-log-prefix --since "$SINCE" app | grep SECURITY_EVENT)"
FAILED=0
for event in DECOY_ENDPOINT_USED FORCED_BROWSING AGENT_PACING TWIN_PAGE_FETCH LOGIN_BRUTE_FORCE \
             SEARCH_PROBING DECRYPT_RATE_EXCEEDED TRAP_RECORD_READ TRAP_INSTRUCTION_FOLLOWED; do
    count="$(printf '%s\n' "$LOG" | grep -c "\"event\":\"$event\"")"
    if [ "$count" -gt 0 ]; then echo "OK    $event ($count)"; else echo "FAIL  $event"; FAILED=1; fi
done
if [ "$FAILED" -ne 0 ]; then echo "SENSORS: FAIL"; exit 1; fi
echo "SENSORS: OK"
