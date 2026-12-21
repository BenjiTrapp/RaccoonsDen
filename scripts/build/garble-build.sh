#!/bin/bash
# goreleaser's `gobinary`. NO -literals, and the reason is measured, not stylistic.
#
# -literals on the FULL tree does not finish inside the release job's budget.
# Run 50846273054 sat in goreleaser's "building binaries" for 29m17s and was
# killed by `timeout-minutes: 30` without producing a single asset; ci.yml
# records the same path cancelled at >37.6 min and >79 min on ubuntu. That is
# why release v1.2.06 was published with zero binaries attached.
#
# -tiny alone is also what `make GARBLE=1` uses (Makefile: GARBLE_FLAGS :=
# -tiny -seed=random); -literals is opt-in there via GARBLE_LITERALS=1. The
# release now matches the default the rest of the repo builds and tests.
exec garble -tiny -seed=random "$@"
