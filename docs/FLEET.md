# Fleet: the self-hosted C2 agent

Beyond the one-shot report [deliver](WEBUI.md), a fleet of POMEGRANATE devices can
check in to a **C2 server the operator runs**. Each device beacons its status on an
interval, and the C2 can task it. This is the self-hosted slice of what Hak5's
Cloud C2 does — POMEGRANATE ships the device agent; the C2 server is yours.

## Bounded by design

It is **off until you enrol**; it talks only to the URL you configure; it
authenticates with an enrolment secret; and — the important part — the C2 can
trigger only a **bounded set of tasks**, never arbitrary ops. Each task still runs
through the core's own scope and transmit gates, so the C2 can ask a device to run
what the operator already put on it, and no more:

- `{"task": "campaign", "name": <template>, "deliver": <url?>}` — run a campaign
- `{"task": "payload", "name": <payload>}` — run an on-device payload
- `{"task": "report", "url": <collector>}` — deliver the report there
- `{"task": "stop"}` — stop the running campaign / payload

The device POSTs `{device, status, results}` to the C2; the C2 replies with
`{"tasks": [...]}`; the device runs them and reports each result on the next
check-in.

## Using it

```
bin/pomctl c2-enroll --url https://c2.example/checkin --device lab-01 \
    --secret <enrolment-secret> --interval 60
bin/pomctl c2            # the enrolment + check-in state (never shows the secret)
bin/pomctl c2-unenroll   # stop checking in
```

## Trust

The agent beacons outbound to your C2 and runs the tasks it returns, so **run your
own C2** and keep the enrolment secret secret. A spoofed or compromised C2 can
trigger the bounded tasks above — which still pass the core's gates — but **cannot
issue arbitrary ops**. This is deliberately narrower than a general remote shell.

## Testing

```
python3 tests/c2_unit.py   # enrol validation; check_in against a loopback C2
                           # (the beacon, the bounded tasks, result reporting);
                           # the gated c2 ops and the bounded dispatch
```
