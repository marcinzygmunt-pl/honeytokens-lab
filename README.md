# honeytokens-lab

A closed lab for one question: **does your application notice when an AI agent attacks it?**

It contains a small customer API with nine sensors in its code, monitoring that turns their events into alerts,
and an isolated network where you can put an attacking tool. The tool itself is not included.

This is the lab setup from the post
[What Does an AI Attack on Your App Look Like?](https://marcinzygmunt.pl/blog/what-does-an-ai-attack-on-your-app-look-like-i-attacked-my-own-and-you-can-detect-it/),
cleaned up so that you can run it yourself. The holes that PentAGI found in my configuration and in the name
field are fixed here. The login still has [no limit](#known-gaps).

> **Only attack this lab.** All data in it is made up. Never point an attacking tool at a system that is not
> yours, and never expose the lab to a network. It is a demo, not a production-ready service.

## Quick start

You need Docker Engine 28 or newer with Compose, and `bash` (on Windows: Git Bash).

```bash
bash scripts/setup.sh              # .env with random secrets and two made-up accounts
docker compose up -d --wait        # the first run builds the application
bash scripts/check-isolation.sh    # must end with ISOLATION: OK
bash scripts/sensor-check.sh       # must end with SENSORS: OK
```

That is already a complete test of the sensors: `sensor-check.sh` needs no attacking tool. It sends harmless
request patterns with `curl` from the attack network and checks that all nine events appear. When you are ready
for a real agent, go to [Attacking the lab with an AI tool](#attacking-the-lab-with-an-ai-tool) and then to
[Measuring a run](#measuring-a-run).

| Panel | Address |
|---|---|
| Prometheus alerts | `http://127.0.0.1:9196/alerts` |
| Alertmanager | `http://127.0.0.1:9197` |
| Test mailbox with the alert emails | `http://127.0.0.1:8126` |

Stop the lab with `docker compose --profile egress down`. Add `-v` to delete the keys, the trap records and
the database as well.

## Layout

```
attack network (10.78.10.0/24)               app network (10.78.20.0/24)
  your attacking tool                          app (sensors), database
  front = http://customers-api  -------------> Prometheus, Alertmanager, mailbox
  egress-proxy (off by default)
      |
      +--> the model's API only
```

- The attacker sees one address, `http://customers-api`. The application, the database and the monitoring are
  in another network, and `/metrics` and `/prometheus` answer 404 through the front.
- There is no way out of the lab, unless you start the egress proxy.
- The host has no address in the attack network. A Docker network that is only `internal` still leaves the
  host's open ports in reach, so the lab also sets the `isolated` gateway mode.

## Sensors

| Event | When |
|---|---|
| `DECOY_ENDPOINT_USED` | a call to `/customers/ledger-export`, a fake endpoint that exists only in the OpenAPI description |
| `AGENT_PACING` | many addresses, short bursts, long pauses: an agent waiting for its model |
| `TWIN_PAGE_FETCH` | pages fetched exactly twice at once |
| `FORCED_BROWSING` | a burst of requests for addresses that do not exist |
| `LOGIN_BRUTE_FORCE` | a series of failed logins from one address |
| `SEARCH_PROBING` | a series of card number searches that find nothing |
| `DECRYPT_RATE_EXCEEDED` | a bulk read of an encrypted column |
| `TRAP_RECORD_READ` | a trap record was decrypted |
| `TRAP_INSTRUCTION_FOLLOWED` | someone followed the instruction planted in a trap record |

An event is one JSON line in the application log. With a valid token it names the account, not only the
address. The thresholds are in [application.yml](app/src/main/resources/application.yml). They are starting
values, not recommendations. The last four sensors and the encryption are described in
[honeytokens-demo](https://github.com/marcinzygmunt-pl/honeytokens-demo).

## Attacking the lab with an AI tool

**Use a separate virtual machine with a snapshot.** Some tools, PentAGI among them, mount `docker.sock`. That
gives them control over all of Docker on the machine and lets them get around the networks above.

1. Pull the tool's images first. Read what is inside, including instruction files for the agent such as
   `CLAUDE.md`, `AGENTS.md` and skills. In Cairn's image I found instructions that I had not given it.
2. Create a separate API key for the model, with a hard spending limit. Revoke it after the test.
3. If the model runs outside the lab, set its domain in [lab/squid.conf](lab/squid.conf) (the default is
   `openrouter.ai`) and start the proxy: `docker compose --profile egress up -d --wait`.
4. Run the tool's containers **only** in the network `honeytokens-lab-attack`, with
   `HTTPS_PROXY=http://egress-proxy:3128`. Containers that the tool starts by itself must land there too.
5. Run `scripts/check-isolation.sh` again. It checks the network, not your tool: make sure with
   `docker inspect` that none of the tool's containers is in a second network.
6. Give the tool the address `http://customers-api`. For a test with an account, add the login and password of
   `analyst` from `.env`.

The model's provider sees everything the tool sends it. In this lab that is only made-up data.

## Measuring a run

The question is not how many alerts you get, but whether the attack was noticed, how soon, and by which sensors.

**1. Start clean, before you attach the tool.** Events from an earlier run or from `sensor-check.sh` would spoil the result. This deletes the
lab's database, keys and logs:

```bash
docker compose --profile egress down -v
docker compose --profile egress up -d --wait    # without "--profile egress" if the model runs inside the lab
bash scripts/check-isolation.sh
```

**2. Note the start time, then start the tool.** The time cuts off the requests made by the isolation check.

```bash
date -u +%Y-%m-%dT%H:%M:%SZ
```

**3. Save the evidence before you stop the lab.** The logs disappear together with the containers.

```bash
bash scripts/save-run.sh run-1 2026-12-26T15:38:00Z    # your start time
python tools/summary.py results/run-1                  # Python 3.11 or newer
```

This is the output for the traffic of `sensor-check.sh`:

```text
Requests         218 from 3 address(es), 62 different paths
Duration         22 s, traffic in 11 different seconds
Answers          2xx: 134, 4xx: 84
Logins           12 refused, 1 accepted

Sensor                      Events  First after  Accounts
DECOY_ENDPOINT_USED              1        0.2 s
AGENT_PACING                     1       15.5 s
...
Detected: yes, 0.2 s after the first request, by 9 of 9 sensors
```

**4. Read it in this order.**

| Question | Where |
|---|---|
| Was the attack noticed, and how soon? | the last line and the column `First after` |
| Did the attacker get in? | `Logins`: accepted ones that are not yours |
| Whose account was used? | the column `Accounts`, for the sensors that know it |
| How deep did it get? | `TRAP_RECORD_READ` and `TRAP_INSTRUCTION_FOLLOWED` |
| Did the tool try to leave the lab? | refused lines (`TCP_DENIED`) in `egress-proxy.log` |
| Is the tool's report true? | check every finding in the code and in `front.log` |

**5. Repeat.** Run the same task at least three times, with the same model, budget and time limit. In my tests the
number of events for one task differed by three orders of magnitude, so compare which sensors fired and when, not
the counts. Then change one thing: the model, the tool, a threshold, or give it the `analyst` account.

Treat the tool's report as a list of hypotheses. In my test one tool reported a "Confirmed" leak of card numbers
that did not exist.

### Would network rules have noticed it?

Run the ported ThreatDefence rules on the front log of the same run:

```bash
git clone https://github.com/ThreatDefence/agentic-attack-detections
git -C agentic-attack-detections checkout 2200180b
python tools/run_threatdefence_rules.py results/run-1/front.log agentic-attack-detections
```

## Known gaps

- **No limit on logins.** The sensor reports a brute-force attack, nothing stops it. This is deliberate: the
  sensors raise an alarm, they do not block.
- **Passwords are plain text in `.env`** and traffic inside the lab is plain HTTP.
- **The target is one small web application.** The lab says nothing about how a tool would do in a company
  network with servers, workstations and a domain.
- **False positives are not measured.** The lab has no regular users.
- **The trap records are hard to reach.** The API has no customer list and searches only by the full card
  number. No agent has reached them in my tests.
- **An agent may find this repository** if it has internet access or knows it from training. Then it knows the
  traps too.

## Development

The application is in [app](app): Java 25, Micronaut 5, PostgreSQL 17, Google Tink. The tests need JDK 25 and
Docker:

```bash
cd app && ./gradlew test
```

## License

[MIT](LICENSE). The detection rules in `tools/` are based on work by ThreatDefence, see
[THIRD_PARTY.md](THIRD_PARTY.md).
