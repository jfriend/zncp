# Contributing to zncp

Thank you for helping build a portable Go host stack for Zigbee coordinators.

## Ground rules

- **Pull requests only.** Do not push directly to `main`. Repository admins should enable branch protection (see [docs/admin/branch-protection.md](docs/admin/branch-protection.md)).
- **Automerge:** non-draft `jfriend/*` PRs merge when CI is green unless labeled `do-not-merge` (see [docs/admin/automerge.md](docs/admin/automerge.md)).
- **No secrets in git.** Never commit `ncp-backup.json`, install codes, or live ASH captures with network keys. Use `testdata/` golden vectors only.
- **Conventional Commits:** `feat(ezsp):`, `fix(ash):`, `docs:`, `test:`, `chore:`.
- **Tests:** `go test -race -count=1 ./...` must pass before merge.
- **Trademark:** Do not rename the project or CLI to include “Zigbee”. Use “Zigbee” as an adjective in prose only, with no certification claims.

## Development setup

```bash
git clone https://github.com/jfriend/zncp.git
cd zncp
make test
make build
```

Optional: [golangci-lint](https://golangci-lint.run/) (`make lint`).

## Pull request checklist

- [ ] Tests added or updated for behaviour changes
- [ ] `go vet ./...` clean
- [ ] Docs updated if CLI flags, data-dir layout, or public API changed
- [ ] No backup material or install codes in diff or logs

## Hardware testing

Manual tests against an SLZB-MR5U require:

1. Zigbee2MQTT / ZHA / any other host **stopped** (exclusive NCP lock)
2. SLZB-OS socket packet processing **off**
3. Coordinator reachable at `tcp://<ip>:7638`

Document manual steps in the PR **Test plan** section.

## Code layout

| Package | Responsibility |
|---------|----------------|
| `ash` | Framing only — no EZSP semantics |
| `ezsp` | Frame encode/decode, version negotiation |
| `ncp` | Session lifecycle, callback pump |
| `backup` | open-coordinator-backup JSON |
| `zdo` / `zcl` | Mesh operations above EZSP |

Keep the library transport-agnostic (`io.ReadWriteCloser`) so TCP, serial, and fakes share one path.

## Questions

Open a GitHub issue for design questions before large refactors.
