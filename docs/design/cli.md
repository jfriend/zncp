# CLI and interactive UI design

This document describes how the **`zncp`** command-line tool is intended to work before implementation begins. It answers the operational question: **yes, something must stay running** to receive live updates from Zigbee devices.

## Long-running vs one-shot

| Mode | Commands | Stays connected? | Use case |
|------|----------|------------------|----------|
| **Daemon / shell** | `zncp run` | **Yes** | Attribute reports, contact closures, sleepy end devices, binding confirmations |
| **Guided setup** | `zncp setup` | During wizard only | First connect, form/adopt network, write data-dir |
| **One-shot** | `version`, `info`, `backup`, `restore`, `permit-join`, `devices`, `leave` | Connect → act → disconnect | Maintenance while Z2M/ZHA are stopped |

Zigbee end devices (especially battery sensors) send updates asynchronously via **ZCL attribute reports** or **ZDO announcements**. The EZSP NCP delivers these on a **callback channel** while the host holds the TCP session. If `zncp` exits, reports are lost until something reconnects and re-subscribes.

`zncp run` is therefore the normal operating mode for debugging or running a small mesh without a separate home-automation host. One-shot commands are for provisioning and backup, not for monitoring.

## Architecture

```mermaid
flowchart TB
  subgraph cli [zncp process]
    Setup["setup wizard"]
    Run["run: TUI + REPL"]
    OneShot["one-shot cmds"]
    DataDir["data-dir JSON"]
    Lib["library: ash ezsp ncp zdo zcl"]
    Setup --> Lib
    Run --> Lib
    OneShot --> Lib
    Lib --> DataDir
  end
  TCP["tcp://host:7638"]
  NCP["SLZB-MR5U NCP"]
  Devices["End devices"]
  Lib -->|"ASH/EZSP"| TCP --> NCP
  NCP <-->|"802.15.4"| Devices
```

Inside `run`:

1. Load `coordinator.json` + restore from `ncp-backup.json` if present.
2. Open TCP, ASH reset, EZSP version negotiate.
3. Start **callback pump** goroutine (incoming EZSP frames → event bus).
4. Render **TUI** (status bar + scrolling event log + input line).
5. On mesh changes (join, leave, TC update), re-export `ncp-backup.json` (0600).

## First-time setup (`zncp setup`)

Triggered when `--data-dir` is missing or has no `coordinator.json`, or when the user runs `zncp setup` explicitly.

### Flow

```
┌─────────────────────────────────────────────────────────────────┐
│  zncp setup                                                     │
│  ─────────────────────────────────────────────────────────────  │
│  Coordinator TCP host [192.168.1.50]:                         │
│  Port [7638]:                                                   │
│                                                                 │
│  Connecting… ✓ ASH up, EZSP v13                                 │
│  NCP EUI64: 00:12:4B:00:XX:XX:XX:XX                             │
│                                                                 │
│  Network state: BLANK (no PAN)                                  │
│                                                                 │
│  › Form a new network                                           │
│    Adopt existing network from backup file                      │
│    Cancel                                                        │
└─────────────────────────────────────────────────────────────────┘
```

**Form new network:**

- Pick channel (11–26) or `auto` (scan, prefer least Wi-Fi overlap).
- Extended PAN ID: NCP-generated unless advanced override.
- Trust Center link key: NCP-generated (never displayed).
- Write `coordinator.json` + `ncp-backup.json`.

**Adopt from backup:**

- Path to `ncp-backup.json` (Z2M export or prior zncp backup).
- Restore to NCP before any join operations.

**Existing network on NCP (Z2M left a PAN):**

- Detect PAN ID / channel / joined count.
- Offer: **Take over** (export backup to data-dir) or **Factory reset NCP** (destructive, confirmed).

## Interactive run (`zncp run`)

A single process combining:

- **Live event log** (attribute reports, joins, leaves, LQI).
- **Command prompt** at the bottom (like a REPL, not a separate shell).
- Optional **Bubble Tea** panels for menus (`?` help, `Tab` completion where feasible).

### Mockup — idle

```
┌ zncp ─ SLZB 192.168.1.50:7638 ─ PAN 0x1A2B ─ ch 25 ─ 3 devices ────────┐
│ joined: 2m   reports: 847   permit: off                                  │
├──────────────────────────────────────────────────────────────────────────┤
│ 10:14:02  report  0xABCD… contact  lumi.sensor_magnet  contact=OPEN       │
│ 10:13:58  report  0x1234… temp     temp.humidity       21.4°C 52%       │
│ 10:13:41  join    0x5678…            IKEA TRADFRI bulb    model=E27 CWS   │
│ 10:12:00  info    NCP connected, EZSP v13, 2 devices                     │
├──────────────────────────────────────────────────────────────────────────┤
│ : permit-join 120█                                                       │
│ help: permit-join | devices | interview | add | remove | backup | quit │
└──────────────────────────────────────────────────────────────────────────┘
```

### Mockup — add device wizard (`add` or `:add`)

```
┌ Add device ──────────────────────────────────────────────────────────────┐
│ Step 1/3  Open network for joining                                       │
│                                                                          │
│   Permit join for [120] seconds  (0 = off, 254 = until disabled)         │
│                                                                          │
│   [ Start ]   [ Cancel ]                                                 │
├──────────────────────────────────────────────────────────────────────────┤
│ Waiting for join…  (put device in pairing mode)                          │
│                                                                          │
│   ◌  …                                                                   │
│   ✓  0x00158D0001234567  joined  LQI 198                                 │
├──────────────────────────────────────────────────────────────────────────┤
│ Step 2/3  Interview (read model, endpoints, clusters)                    │
│ Step 3/3  Friendly name [Hall contact]:                                  │
│                                                                          │
│   Saved to devices.json (local catalog)                                  │
└──────────────────────────────────────────────────────────────────────────┘
```

### Mockup — remove device (`remove <ieee>`)

```
┌ Remove device 0x00158D0001234567 ────────────────────────────────────────┐
│  Friendly name: Hall contact                                             │
│  Manufacturer / model: LUMI / lumi.sensor_magnet.aq2                     │
│                                                                          │
│  › Leave network (ZDO Leave — device can rejoin later)                   │
│    Forget locally (drop from zncp catalog only; device still on PAN)     │
│    Force remove (Leave + drop bindings; use if unresponsive)             │
│    Cancel                                                                 │
└──────────────────────────────────────────────────────────────────────────┘
```

The distinction is deliberate: **leave** vs **forget** vs **force remove**.

## Command tree

```
zncp
├── version
├── setup                    # guided wizard (also auto-offered if no state)
├── run                      # long-running TUI + REPL
├── info
├── backup
├── restore
├── permit-join [--seconds N]
├── devices [--json]
└── leave <ieee>

Inside `zncp run` (REPL / colon commands):
  help
  info
  permit-join [seconds] | join off
  devices
  interview <ieee>
  add                        # wizard: permit → wait join → interview → name
  remove <ieee>              # menu: leave / forget / force
  read <ieee> <cluster> <attr>
  write <ieee> …             # when ZCL slice exists
  backup
  quit | exit
```

One-shot CLI flags mirror the REPL for scripting and CI (`zncp permit-join --seconds 60`).

## Local device catalog

Optional `devices.json` in the data-dir (non-secret, 0644):

```json
{
  "devices": [
    {
      "ieee": "0x00158d0001234567",
      "friendly_name": "Hall contact",
      "manufacturer": "LUMI",
      "model": "lumi.sensor_magnet.aq2",
      "interviewed_at": "2026-08-17T10:13:41Z"
    }
  ]
}
```

This is a **zncp-local** catalog for operator convenience.

## Implementation notes

- **TUI library:** [Charm Bubble Tea](https://github.com/charmbracelet/bubbletea) + [lipgloss](https://github.com/charmbracelet/lipgloss) for layout; fall back to simple line mode with `--no-ui` for headless/log-only.
- **Surveys in setup:** [survey](https://github.com/AlecAivazis/survey) or Bubble Tea forms — same UX patterns as modern CLI tools.
- **Exclusive lock:** fail fast if TCP connect succeeds but ASH never gets RSTACK (port held / wrong mode).
- **Signals:** `SIGINT`/`SIGTERM` → graceful shutdown, final backup if mesh changed.
- **Logging:** structured stderr; never log backup bytes or install codes.
