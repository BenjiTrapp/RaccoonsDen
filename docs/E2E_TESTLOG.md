# End-to-End Test Log

This file records end-to-end evidence and the check inventory of the live demo.

## `scripts/full-live-demo.sh`'s `rust_stage`

`rust_stage` currently defines 16 `_rchk` checks (the stub and persist half) and
24 `_pchk` checks (the carried-command parity sweep), for 40 helper checks in
total. The bof group also carries inline assertions, so a clean run prints a
total larger than 40/40.

The current helper inventory is 40/40 checks when all pass. No clean run's
transcript is committed for this revision; this entry records the check
inventory the script currently defines, not a claimed passing output.
