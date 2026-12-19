# zncp

**zncp** (*Zigbee **N**etwork **C**o-**P**rocessor host*) is an open-source Go library and CLI for hosting a Zigbee coordinator over Silicon Labs **ASH + EZSP**. It targets TCP-attached co-processors such as the [SLZB-MR5U](https://www.zigbee2mqtt.io/guide/adapters/slzb-06m.html) (`tcp://host:7638`), with a planned second adapter for Texas Instruments **ZNP** radios in the same module.

> **Trademark:** “Zigbee” is a registered trademark of the Connectivity Standards Alliance (CSA). This project is **not** certified by the CSA and makes no compliance claims. The name **zncp** deliberately avoids “Zigbee” in the product identifier.

## Why this exists

There is no production-grade, pure-Go EZSP host stack today. Home Assistant and Zigbee2MQTT implement EZSP in Python/TypeScript (via bellows / zigbee-herdsman). **zncp** is the Go equivalent of that radio layer — importable as a library and usable standalone via the **`zncp`** CLI.

## Features (roadmap)

| Area | Status |
|------|--------|
| ASH framing (UG101) | implemented |
| EZSP coordinator host (ember / v13+) | version, form/adopt, backup, messaging |
| NCP backup (open-coordinator-backup JSON) | implemented |
| Guided `zncp setup` wizard | implemented |
| Long-running `zncp run` + interactive shell | implemented (Bubble Tea TUI; `--no-ui` line mode) |
| ZDO permit-join / leave / interview | implemented |
| ZCL device classes (OnOff, Level, Temp/Humidity) | implemented |
| Device catalog + converter framework | implemented (Shelly Wave-1 sensors, buttons, door/window, flood, H&T) |
| TI ZNP adapter (shared ZCL layer) | future |

## Quick start

```bash
go install github.com/jfriend/zncp/cmd/zncp@latest   # once releases exist

# First-time setup (connect, form or adopt network, write state files)
zncp setup --host 192.168.1.50 --form --channel 25

# Stay connected and receive live reports (required for sensors & contacts)
zncp run --no-ui

# One-shot maintenance (coordinator must not be in use by Z2M/ZHA or another host)
zncp info
zncp backup
zncp permit-join --seconds 120
zncp devices
```

**Important:** only **one client** may hold the NCP at a time. Stop Zigbee2MQTT, ZHA, or any other host application before pointing **zncp** at the coordinator.

On the SLZB-MR5U, leave **socket packet processing off** so the TCP stream is raw ASH/EZSP (matching Z2M/ZHA).

## Data directory

Default: `~/.config/zncp` (override with `--data-dir`). Directory mode **0700**; secret files **0600**.

| File | Secret? | Purpose |
|------|---------|---------|
| `coordinator.json` | no | Host, port, PAN, channel, EUI64, EZSP version |
| `ncp-backup.json` | **yes** | [open-coordinator-backup](https://github.com/zigpy/open-coordinator-backup) JSON — interoperable with Z2M/ZHA |
| `install-codes.json` | **yes** | Optional Z3 install codes for trusted join |
| `devices.json` | no | Local friendly names / interview cache |

Backup material is never logged or printed. Other applications can import the same JSON (open-coordinator-backup format).

See [docs/design/cli.md](docs/design/cli.md) for the interactive CLI design, command tree, and UI mockups.

## Repository layout

```
ash/          ASH framing
ezsp/         EZSP protocol
ncp/          Coordinator host (session + live Host)
backup/       open-coordinator-backup encode/decode
device/       Local devices.json catalog
converter/    Device-quirk framework (Shelly example)
zdo/          ZDO operations
zcl/          ZCL clusters (practical subset)
cmd/zncp/     CLI binary
internal/     Test doubles and non-public helpers
docs/         Design and admin notes
testdata/     Golden vectors (no live keys)
```

## Development

```bash
make test    # go test -race ./...
make vet
make build   # bin/zncp
```

CI runs on every pull request. **Direct pushes to `main` are disallowed** — see [docs/admin/branch-protection.md](docs/admin/branch-protection.md).

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md). Use conventional commits (`feat(ash):`, `fix(ezsp):`, …). All changes go through pull requests.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

Copyright © 2026 Jonathan Friend.
