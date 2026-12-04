# Payloads: on-device automation scripts

A **payload** is a small script the core runs through its own gated API — the
scriptable automation Hak5's DuckyScript gives the Pager, in POMEGRANATE's terms.
Each line is one API op (the same ops `pomctl` and the web UI use) with its args,
plus `WAIT` to pause. Because every step runs through the normal API, a payload
can do nothing the operator could not do by hand: the **scope and transmit gates
still apply**, step by step.

## Grammar

One command per line; `#` and blank lines are ignored:

```
# bring up a blue watch, hold, then report and ship it
module.start name=recon
module.start name=apwatch
module.start name=deauthwatch
WAIT 300
module.stop name=deauthwatch
module.stop name=apwatch
module.stop name=recon
engagement.deliver url=https://collector.example/intake
```

`WAIT <seconds>` pauses (a float). An argument value becomes an int / float / bool
when it looks like one (`value=36`, `enabled=true`, `factor=1.5`), otherwise a
string.

## Running

Payloads live in `<state-dir>/payloads/*.payload` (by default
`/var/lib/pomegranate/payloads/`):

```
bin/pomctl payloads                       # list them and the run state
bin/pomctl payload-run blue-watch         # run one on the device, by name
bin/pomctl payload-run --file ./x.payload # read a local file and run it
bin/pomctl payload-stop                   # interrupt the running payload
```

Running a payload is a **gated** op (you authenticate), and each step is
dispatched authenticated but still passes the core's own checks — a payload cannot
widen its scope or transmit out of it.

## Trust

A payload drives the gated ops (start a module, edit scope, deliver a report), so
treat one like a command you are about to run as the operator. The payloads
directory is yours to control.

## Testing

```
python3 tests/payload_unit.py   # the grammar and its errors, value coercion, the
                                # runner, and the gated payloads / run / stop ops
```
