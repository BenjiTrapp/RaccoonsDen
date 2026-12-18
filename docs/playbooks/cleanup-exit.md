# Playbook 4 — Cleanup & Exit

**Goal:** Tear down cleanly at the end of an engagement — remove persistence,
purge implant binaries, rotate the wire key on suspicion, and close the
engagement with a redacted report.

> ⚖️ Cleanup is mandatory, not optional: leave no running implants or
> persistence artifacts outside the engagement.

---

## Step 1 — Remove persistence per peer

For **every** peer where persistence was set in Playbook 1:

```sh
use <peerID>
persist status        # what is set?
persist remove        # remove the systemd unit / schtask / launchd job again
persist status        # verify: nothing left
```

## Step 2 — Terminate / purge the implant

```sh
# Gentle variant — just shut down the agent:
kill

# Full variant — remove persistence + binary and terminate:
purge
```

`purge` is the hard teardown (removes persistence **and** the binary and
terminates the process). Use it on every deployed host you no longer need.

## Step 3 — TTL/silence self-destruct (safety net)

If the rascal was started with a lifetime/silence limit
(`pkg/stealth/ttl.go`: `MaxLifetime` / `MaxSilence`), it cleans itself up if the
operator never gets to a manual purge (e.g. loss of contact). This is a
fallback — **do not rely on it** instead of active cleanup.

## Step 4 — Key rotation on suspected compromise

If the PSK might have been exposed, rotate the wire key live over the mesh
(grace window: both keys briefly accepted):

```sh
rotate-psk 60          # 60s grace; prints the new PSK
```

> Rest-gap (honest): sealing/opening/grace of the rotation message is
> implemented and tested, but the **live re-switch** of the complete running
> libp2p key schedule (swarm key/topic/protocol ID/pnet) of an active session
> is **not** yet wired up. For a guaranteed clean cut: distribute the new PSK
> and restart the rascals.

## Step 5 — Close the engagement & report

```sh
kitgen engagement close acme-2026
kitgen report generate --engagement acme-2026 --format markdown --out acme-2026.md
# or machine-readable:
kitgen report generate --engagement acme-2026 --format json --out acme-2026.json
```

The report is built from the engagement's **isolated** audit log (which the
rascals/the controller wrote there via `-engagement acme-2026`) and is redacted
(no secrets in cleartext).

## Step 6 — Verification

- `persist status` on all (still reachable) peers → empty.
- `peers` → no unexpectedly alive agents left.
- Proofread the report: does the step list match what was actually done?
- Dead-drop blobs with a short TTL are worthless after expiry anyway; still,
  actively remove published blobs (HTTP file/TXT record/Gist).

---

## Checklist

- [ ] Persistence removed on every deploy host (`persist remove` / `purge`)
- [ ] All implants terminated (`kill`/`purge`), `peers` empty
- [ ] Dead-drop blobs unpublished
- [ ] PSK rotated **if** exposed (otherwise n/a)
- [ ] Engagement closed (`kitgen engagement close`)
- [ ] Report generated and proofread (`kitgen report generate`)

## Detection Pairing

- `purge`/self-delete: `detection/sigma/staged_stub_selfdestruct.yml` describes
  the "process deletes its own image" pattern (the temporal correlation to the
  child spawn has to be expressed as a SIEM correlation rule — pure Sigma
  cannot do that, see the rule caveat).

↩ Back to the [playbook index](README.md).
