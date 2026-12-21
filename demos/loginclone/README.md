# Login Clone + Evilginx Demo

A self-contained Docker demo that exercises the full **Login Clone → BITB →
Evilginx** pipeline:

1. **Login Clone** discovers the target's Entra / Google / Okta tenant and
   clones the login page with headless Chrome
2. **Phishlet Generator** produces a ready-to-use Evilginx phishlet YAML
   from the clone result
3. **BITB Builder** wraps the cloned page in a Browser-in-the-Browser frame
   with the injected credential logger
4. **Loot Receiver** collects harvested credentials at `/api/loginclone/loot`

## What it runs

| Container | Purpose |
|-----------|---------|
| `lc-operator` | Rascal + Controller with Chromium (the Login Clone host) |
| `lc-evilginx` | Evilginx instance with the auto-generated phishlet |

## Usage

```bash
# Start (builds + deploys, ~2 min)
./demos/loginclone/loginclone-demo.sh start

# Run the E2E test (clone → phishlet → BITB → verify)
./demos/loginclone/loginclone-demo.sh test

# Stop + clean up
./demos/loginclone/loginclone-demo.sh stop

# Status
./demos/loginclone/loginclone-demo.sh status
```

### Environment overrides

| Variable | Default | Purpose |
|----------|---------|---------|
| `DOCKER` | `docker` | Docker binary path |
| `PORT` | `8802` | Console UI port on the host |
| `DOMAIN` | `microsoft.com` | Target domain for the E2E test |
| `EVILGINX_IMAGE` | `isaudits/evilginx` | Evilginx Docker image |
| `MESH_PSK` | `loginclone-demo-psk-32bytes-ok` | PSK shared by the operator rascal + controller |

## What the E2E test verifies

1. Login Clone API returns a valid result with `tenant_id`, `page_title`,
   `clone_b64`, `screenshot_b64`, and `form_fields`
2. The phishlet generator produces valid YAML with `proxy_hosts`,
   `auth_tokens`, and `credentials` sections
3. The cloned HTML contains form fields (`loginfmt` / `passwd` or equivalent)
4. The credential logger script is injected (contains `LOOT_ENDPOINT`)
5. The loot receiver endpoint accepts a POST and returns `{"ok": true}`

## Files

| File | Purpose |
|------|---------|
| `loginclone-demo.sh` | Bash driver (start/stop/status/test) |
| `README.md` | This file |

## Honest limitations

- The E2E test **does not submit real credentials** to any login page. It
  clones the rendered DOM and verifies the pipeline structurally.
- Evilginx requires a **real domain with DNS** to function as a relay; the
  demo starts it with a loopback config so the phishlet loads but cannot
  actually proxy. This proves the phishlet is syntactically valid, not that
  the full AiTM chain works end-to-end.
- Headless Chrome in Alpine can be slow on emulated architectures.
