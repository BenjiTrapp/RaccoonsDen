/*
 * Tamper rule storage and application.
 *
 * Rules arrive from the viewer as one TLSI_FRAME_RULES payload that replaces
 * the whole set, so there is no incremental-update state to get wrong. The
 * hot path takes a read lock; swaps take the write lock.
 */

#ifndef TLSI_RULES_H
#define TLSI_RULES_H

#include <stddef.h>
#include <stdint.h>

void tlsi_rules_init(void);

/* Parse and install a rule set. Malformed entries are skipped individually so
 * one bad regex cannot disarm the rest. */
void tlsi_rules_load(const uint8_t *payload, size_t len);

int tlsi_rules_count(void);

/* Comma separated list of TLS stacks whose symbols we actually resolved. */
const char *tlsi_engines_hooked(void);

#endif /* TLSI_RULES_H */
