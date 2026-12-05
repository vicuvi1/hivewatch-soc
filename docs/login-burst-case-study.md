# Investigate an SSH login burst in two minutes

**Question.** Should an IP that produces six SSH failures and six Telnet failures generate an SSH brute-force alert?

## What the replay shows

The replay uses synthetic observations and the reserved documentation IP `192.0.2.41`. It sends observations directly through HiveWatch’s normal ingestion pipeline. The replay opens no honeypot ports and uses a temporary SQLite database with external enrichment and notifications disabled.

| Step | Observed outcome |
| --- | --- |
| Six SSH and six Telnet failures from the same source | Zero alerts. Each sensor and destination port has its own counter. |
| Four additional SSH failures on port 2222 | One high-severity SSH brute-force alert, mapped to ATT&CK T1110.001. |
| Open **Review evidence** | Ten SSH event IDs with UTC timestamps, a measured span of 15 seconds, and a threshold of ten failures in 60 seconds. |
| Check the JSON and API | The 16 observations and one finding are persisted. All ten displayed IDs match SSH observations in SQLite. |

![HiveWatch dashboard showing the replay and its single high-severity detection](login-burst-dashboard.png)

![Expanded finding showing the SSH scope, correlation threshold, timestamps, and event IDs](login-burst-evidence.png)

## Reproduce and hand off

Install the repo’s dependencies, then run these commands from the repository root.

```text
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m tools.review_login_burst
python -m tools.review_login_burst --serve
```

Open [the local dashboard](http://127.0.0.1:8000), expand **Review evidence**, and compare the observation IDs with [the events endpoint](http://127.0.0.1:8000/api/events). [The alerts endpoint](http://127.0.0.1:8000/api/alerts) preserves the window and observation references. Stop the local server with Ctrl+C when finished.

For a SOC handoff, record the source, destination service and port, UTC range, trigger count, and observation IDs. Check whether the failures are followed by a successful authentication in the system of record and whether the source is an expected scanner, service, or shared gateway. An alert on the decoy shows that the configured threshold was met. Attribution and production impact require corroboration.

## Engineering decisions

- Burst state and cooldowns are keyed by source IP, sensor, destination port, and simulated versus sensor traffic. Other rolling rules also keep simulated and sensor observations separate.
- The burst evidence keeps timestamps and event IDs without copying attempted passwords into the alert. It includes up to the latest 20 event references and states the full window count.
- Regression tests cover mixed sensors, ports and provenance; duplicate observation IDs; late arrivals within the window; and observations that arrive after their window has expired.
- The replay verifies detection, persistence, API responses, and browser rendering using synthetic observations. It gives a repeatable result independent of internet traffic.
