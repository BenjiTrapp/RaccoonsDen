# Security Policy

Raccoon's Den is a security-research and **authorized** red-team framework. This
policy is about vulnerabilities **in the framework itself** — not a channel for
reporting operational misuse (see [Scope](#scope)).

## Supported versions

The project is pre-1.0 and moves fast. Only the latest `main` and the most recent
tagged release receive security fixes. There is no back-porting to older tags.

| Version | Supported |
|---|---|
| `main` (HEAD) | ✅ |
| latest release tag | ✅ |
| older tags | ❌ |

## Reporting a vulnerability

Use the [private vulnerability reporting form](https://github.com/BenjiTrapp/RaccoonsDen/security/advisories/new).
Keep vulnerability details out of public issues, discussions and pull requests.
If the form is unavailable, request a private contact channel without disclosing
the affected component or the vulnerability.

Remove credentials, personal information and client data from reproductions,
screenshots and logs before sharing them.

Please include:

- affected component (`rascal`, `controller`, `kitgen`, or a `pkg/…` package),
- OS/arch and Go version,
- a minimal reproduction, and
- impact assessment (what an attacker gains).

### What to expect

- **Acknowledgement:** within 5 business days.
- **Triage / severity assessment:** within 10 business days.
- **Fix or mitigation plan:** communicated after triage; timeline depends on severity.
- We will credit reporters who wish to be credited once a fix ships.

## Scope

**In scope** — defects in the framework's own security posture, e.g.:

- signature-verification bypass (the Ed25519 fail-closed command path),
- key-schedule weaknesses (`pkg/keyderiv`), crypto misuse, nonce reuse,
- memory-safety / injection bugs in the Go or C (BOF / stub) code,
- a documented **rest-gap** that is actually exploitable *beyond* what the honesty
  contract already discloses (see [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md)).

**Out of scope:**

- Behaviour that is already a **documented rest-gap** in `docs/THREAT-MODEL.md` or
  the blueprints — that is disclosed, not a hidden vulnerability. If you believe a
  rest-gap is *worse* than documented, that **is** in scope.
- Reports of someone using the tool against systems they are not authorized to test.
  This project provides no takedown/abuse channel; contact the relevant platform,
  CERT, or law-enforcement instead.
- Findings that require an already-compromised operator host or a leaked operator
  private key — those are outside the tool's trust boundary (see the threat model).

## Authorized use only

Raccoon's Den is intended solely for security testing you are **explicitly
authorized** to perform, within a defined engagement scope, and for research in
isolated lab environments. Using it otherwise may be illegal. The maintainers
accept no liability for misuse. See [`LICENSE`](LICENSE) (GPL-3.0) and the
[Code of Conduct](CODE_OF_CONDUCT.md).
