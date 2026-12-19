# Golden ASH/EZSP vectors only — never commit live network keys or backups.
# See CONTRIBUTING.md.

`ash/ug101.json` holds CRC-verified frames from Silicon Labs UG101
(RST, RSTACK, ACK, NAK, DATA). Do not add live ASH captures.

Backup unit tests use synthetic keys (`0xA5…` / `0xB1…`) in memory or under
`$TMPDIR` — never files named `ncp-backup.json` inside this tree.
