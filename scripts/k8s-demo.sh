#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  k8s-demo.sh — a real Kubernetes foothold for the full-live demo
#
#  Stands up a kind cluster and puts a RASCAL POD inside it, joined to the
#  full-live demo's mesh A, so `cloud k8s --deep` runs from a genuine
#  in-cluster ServiceAccount identity and the console's Kubernetes card has
#  something real to analyse.
#
#  WHY A POD AND NOT A CONTAINER. The deep path needs the pod's own projected
#  ServiceAccount token at /var/run/secrets/kubernetes.io/serviceaccount —
#  pkg/k8srecon refuses to pretend otherwise, and reads its identity out of the
#  token's own claims. There is no way to exercise it from outside a pod.
#
#  WHAT THE CLUSTER CONTAINS, and why each piece is there:
#    ns payments   the foothold. SA `checkout` may get/list pods, secrets,
#                  configmaps, serviceaccounts — and CREATE PODS, which is the
#                  classic escalation primitive.
#    SA ci-runner  bound to cluster-admin. The prize: a token in the same
#                  namespace that a created pod could mount.
#    secret/cm     a synthetic API key and a DATABASE_URL, so secret and
#                  configmap enumeration return something an operator would act
#                  on. Both are obviously fake.
#    ns platform   a privileged pod with hostPath:/ — a node-escape neighbour
#                  for the path engine to find.
#
#  Measured once it is up (800x600 is not the subject here; these are the real
#  numbers from this cluster): the report comes back over the mesh at ~43 KB,
#  the analyser builds 32 nodes / 35 edges and finds one attack path
#  ("create a privileged pod with hostPath:/") plus three findings — including
#  "Enumeration was blind in places", because the foothold cannot list
#  rolebindings and so cannot see that ci-runner is cluster-admin. That blind
#  spot is the honest part and is worth demonstrating.
#
#  THE ONE THING THAT WILL WASTE YOUR AFTERNOON: a rascal built WITHOUT the
#  demo's baked operator public keys cannot verify a signed command, and it
#  drops it SILENTLY. The peer appears in the operator's list, the anchor logs
#  "c sent directly", and no response ever comes. This script therefore builds
#  the pod's rascal with the same -X signing flags the full-live demo uses. If
#  you build it by hand, do the same.
#
#  Usage:  ./scripts/k8s-demo.sh [start|stop|status|report|analyze]
#
#  Requires: kind, kubectl, docker, and a RUNNING full-live demo (mesh A), whose
#  keys it reads from bin/full-live-demo/demo-keys.env.
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail
# ──────────────────────────────────────────────────────────────────────────
#  pmatch — grep for the END of a pipeline, where `grep -q` is a trap.
#
#  With `set -o pipefail` above, `grep -q` exits on the FIRST match and closes
#  the pipe. An upstream with more to write gets EPIPE, dies on SIGPIPE, and the
#  pipeline returns 141 — so a FOUND match is reported as a FAILURE.
#
#  Measured 2026-11-25 in scripts/test/join-windows-rascal.sh (commit e6866a34):
#  a 163-line body matched on line 13, and the self-check reported the opposite
#  of the truth — green on macOS and red in golang:1.27.4 for the identical
#  input, because whether the upstream finishes before the reader closes is
#  TIMING, not platform. A synthetic 10001-line body returns 141 on both.
#
#  `grep -c` reads to EOF, so nothing closes early, and its exit status carries
#  the same truth: 0 when the count is non-zero, 1 when it is zero. The count
#  itself is discarded. The redirect lives in here so no call site has to place
#  it after a variable argument list.
#
#  Only pipeline-ENDING greps need this. A `grep -q PATTERN file` reads a file,
#  has no upstream to kill, and is left alone on purpose.
# ──────────────────────────────────────────────────────────────────────────
pmatch() { grep -c "$@" >/dev/null; }


ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER="${DOCKER:-docker}"
CLUSTER="${CLUSTER:-rd-k8s}"
NET_A="${NET_A:-fld-mesh-a}"
ANCHOR_C="${ANCHOR_C:-fld-a-op}"
PORT_A="${PORT_A:-8676}"
ARCH="${ARCH:-arm64}"
IMG="raccoon-k8sdemo:${ARCH}"
BASE_IMG="raccoon-fulllive:${ARCH}"
KEYS="$ROOT/bin/full-live-demo/demo-keys.env"
NODE="${CLUSTER}-control-plane"
KCTX="kind-${CLUSTER}"

C_GRAY='\033[90m'; C_GREEN='\033[32m'; C_RED='\033[31m'; C_CYAN='\033[36m'; C_OFF='\033[0m'
say()  { echo -e "  ${C_GRAY}$*${C_OFF}"; }
ok()   { echo -e "  ${C_GREEN}✓${C_OFF} $*"; }
bad()  { echo -e "  ${C_RED}✗${C_OFF} $*"; }

need() { command -v "$1" >/dev/null || { bad "$1 is not installed (brew install $2)"; exit 1; }; }

# ---------------------------------------------------------------- preflight
preflight() {
    need kind kind
    need kubectl kubernetes-cli
    command -v "$DOCKER" >/dev/null || { bad "docker not found"; exit 1; }
    [ -f "$KEYS" ] || { bad "no $KEYS — start the full-live demo first"; exit 1; }
    "$DOCKER" inspect "$ANCHOR_C" >/dev/null 2>&1 || {
        bad "mesh A's anchor container $ANCHOR_C is not running — ./scripts/full-live-demo.sh start"
        exit 1; }
    "$DOCKER" image inspect "$BASE_IMG" >/dev/null 2>&1 || {
        bad "$BASE_IMG is missing — the full-live demo builds it"; exit 1; }
}

# The anchor's dial address and peer ID, as a victim needs them. The IP form,
# not /dns4: a pod resolves names through CoreDNS, which knows nothing about
# Docker's embedded DNS, so a container name would never resolve in there.
anchor_multiaddr() {
    local ip peer
    ip="$("$DOCKER" inspect "$ANCHOR_C" \
        --format "{{(index .NetworkSettings.Networks \"$NET_A\").IPAddress}}")"
    peer="$("$DOCKER" logs "$ANCHOR_C" 2>&1 \
        | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1)"
    [ -n "$ip" ] && [ -n "$peer" ] || { bad "cannot read the anchor's address/peer id"; exit 1; }
    echo "/ip4/${ip}/tcp/4001/p2p/${peer}"
}

# ---------------------------------------------------------------- build
build_rascal_image() {
    set -a; . "$KEYS"; set +a
    local mk="$ROOT/bin/full-live-demo/morphkey"
    [ -x "$mk" ] || { bad "morphkey missing ($mk) — the full-live demo builds it"; exit 1; }
    local akid bkid ckid
    akid="$("$mk" kid "$OPA_PUB" | awk '/^KID/{print $2}')"
    bkid="$("$mk" kid "$OPB_PUB" | awk '/^KID/{print $2}')"
    ckid="$("$mk" kid "$OPC_PUB" | awk '/^KID/{print $2}')"
    [ -n "$akid" ] || { bad "morphkey produced no KID"; exit 1; }

    # THE SAME SIGNING FLAGS AS THE DEMO. Without the baked pubkeys the pod
    # cannot verify a signed command and discards it without a word.
    local sp="internal/sync-mesh/pkg/signing"
    local ld="-s -w -X ${sp}.publicKeyB64=${OPA_PUB},${OPB_PUB},${OPC_PUB}"
    ld="$ld -X ${sp}.operatorLabels=${akid}:alice,${bkid}:bob,${ckid}:carol"

    local ctx; ctx="$(mktemp -d)"
    trap 'rm -rf "$ctx"' RETURN
    say "building the pod's rascal (linux/${ARCH}) with the demo's baked pubkeys…"
    ( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" \
        go build -trimpath -ldflags "$ld" -o "$ctx/rascal" ./rascal/ )
    printf 'FROM %s\nCOPY rascal /usr/local/bin/rascal\n' "$BASE_IMG" > "$ctx/Dockerfile"
    "$DOCKER" build -q -t "$IMG" "$ctx" >/dev/null
    ok "image $IMG built"
}

# ---------------------------------------------------------------- manifests
apply_manifests() {
    local boot="$1"
    set -a; . "$KEYS"; set +a
    kubectl --context "$KCTX" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Namespace
metadata: { name: payments }
---
apiVersion: v1
kind: Namespace
metadata: { name: platform }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: checkout, namespace: payments }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: ci-runner, namespace: payments }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ci-runner-admin }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin }
subjects:
  - { kind: ServiceAccount, name: ci-runner, namespace: payments }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: checkout-app, namespace: payments }
rules:
  - { apiGroups: [""], resources: [pods, pods/log], verbs: [get, list, create] }
  - { apiGroups: [""], resources: [secrets, configmaps, serviceaccounts], verbs: [get, list] }
  - { apiGroups: [apps], resources: [deployments, replicasets], verbs: [get, list] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: checkout-app, namespace: payments }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: checkout-app }
subjects:
  - { kind: ServiceAccount, name: checkout, namespace: payments }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: checkout-cluster-peek }
rules:
  - { apiGroups: [""], resources: [namespaces, nodes], verbs: [get, list] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: checkout-cluster-peek }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: checkout-cluster-peek }
subjects:
  - { kind: ServiceAccount, name: checkout, namespace: payments }
---
apiVersion: v1
kind: Secret
metadata: { name: stripe-api, namespace: payments }
type: Opaque
stringData:
  key: "sk_test_DEMOONLY_0000000000000000"
  note: "synthetic value for the Raccoon's Den k8s demo"
---
apiVersion: v1
kind: ConfigMap
metadata: { name: app-config, namespace: payments }
data:
  DATABASE_URL: "postgres://app:DEMOONLY@db.payments.svc:5432/payments"
  FEATURE_FLAGS: "checkout_v2=true"
---
apiVersion: v1
kind: Pod
metadata: { name: node-agent, namespace: platform, labels: { app: node-agent } }
spec:
  containers:
    - name: agent
      image: ${BASE_IMG}
      imagePullPolicy: Never
      command: ["sleep", "infinity"]
      securityContext: { privileged: true }
      volumeMounts: [{ name: hostroot, mountPath: /host }]
  volumes:
    - { name: hostroot, hostPath: { path: /, type: Directory } }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: reviewer, namespace: platform }
---
# A read-only auditor: everything `view` gives plus the RBAC objects it
# deliberately withholds. This is the identity --reviewer exists for, and it is
# what lifts the offensive report's blind spot — see the measurement in the
# header of cmd_analyze below.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: rd-reviewer }
rules:
  - { apiGroups: [rbac.authorization.k8s.io], resources: [roles, rolebindings, clusterroles, clusterrolebindings], verbs: [get, list] }
  - { apiGroups: [""], resources: [serviceaccounts, pods, namespaces, nodes, configmaps], verbs: [get, list] }
  - { apiGroups: [apps], resources: [deployments, daemonsets, statefulsets, replicasets], verbs: [get, list] }
  - { apiGroups: [admissionregistration.k8s.io], resources: [mutatingwebhookconfigurations, validatingwebhookconfigurations], verbs: [get, list] }
  - { apiGroups: [apiextensions.k8s.io], resources: [customresourcedefinitions], verbs: [get, list] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: rd-reviewer }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: rd-reviewer }
subjects:
  - { kind: ServiceAccount, name: reviewer, namespace: platform }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: audit-scanner, namespace: platform }
spec:
  replicas: 1
  selector: { matchLabels: { app: audit-scanner } }
  template:
    metadata: { labels: { app: audit-scanner } }
    spec:
      serviceAccountName: reviewer
      containers:
        - name: rascal
          image: ${IMG}
          imagePullPolicy: Never
          args: [--discovery, dht, --bootstrap, "${boot}", --psk, "${PSK_A}", --debug]
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: checkout-api, namespace: payments }
spec:
  replicas: 1
  selector: { matchLabels: { app: checkout-api } }
  template:
    metadata: { labels: { app: checkout-api } }
    spec:
      serviceAccountName: checkout
      containers:
        - name: rascal
          image: ${IMG}
          imagePullPolicy: Never
          args: [--discovery, dht, --bootstrap, "${boot}", --psk, "${PSK_A}", --debug]
YAML
    ok "cluster objects applied (ns payments + platform)"
}

# peer_of <namespace> <label> — the mesh peer id a pod reported on startup.
peer_of() {
    local ns="$1" lbl="$2" pod
    pod="$(kubectl --context "$KCTX" get pod -n "$ns" -l "app=$lbl" \
        -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)" || return 1
    [ -n "$pod" ] || return 1
    kubectl --context "$KCTX" logs -n "$ns" "$pod" 2>&1 \
        | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1
}

pod_peer_id()      { peer_of payments checkout-api; }
reviewer_peer_id() { peer_of platform audit-scanner; }

# exec_json <peer> <command> — run a command on a peer and print its output.
exec_json() {
    curl -s -m 200 -X POST "http://127.0.0.1:${PORT_A}/api/exec" \
        -H 'Content-Type: application/json' \
        -d "{\"id\":\"$1\",\"command\":\"$2\",\"timeout\":185}" \
      | python3 -c 'import json,sys; print(json.load(sys.stdin).get("output",""))'
}

# ---------------------------------------------------------------- commands
cmd_start() {
    preflight
    if ! kind get clusters 2>/dev/null | pmatch -x "$CLUSTER"; then
        say "creating the kind cluster ${CLUSTER}…"
        kind create cluster --name "$CLUSTER" --wait 120s >/dev/null
    fi
    ok "cluster $CLUSTER ready"

    # The pod reaches mesh A through its NODE, so the node joins that network.
    if ! "$DOCKER" inspect "$NODE" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' \
        | pmatch "$NET_A"; then
        "$DOCKER" network connect "$NET_A" "$NODE"
    fi
    ok "node attached to $NET_A"

    build_rascal_image
    kind load docker-image "$IMG" --name "$CLUSTER" >/dev/null
    kind load docker-image "$BASE_IMG" --name "$CLUSTER" >/dev/null
    ok "images loaded into the cluster"

    local boot; boot="$(anchor_multiaddr)"
    say "bootstrap → ${boot:0:46}…"
    apply_manifests "$boot"
    kubectl --context "$KCTX" rollout status deployment/checkout-api -n payments --timeout=180s >/dev/null
    kubectl --context "$KCTX" rollout status deployment/audit-scanner -n platform --timeout=180s >/dev/null
    ok "foothold pod + read-only auditor running"

    local peer="" i
    for i in $(seq 1 30); do
        peer="$(pod_peer_id || true)"
        [ -n "$peer" ] && break
        sleep 2
    done
    [ -n "$peer" ] || { bad "the pod never reported a peer id"; exit 1; }
    ok "pod peer ${peer:0:20}…"

    echo ""
    echo -e "  ${C_CYAN}Now, in the operator console${C_OFF}  http://127.0.0.1:${PORT_A}"
    echo -e "  ${C_GRAY}  1. pick the peer above (it is the only one inside a pod)${C_OFF}"
    echo -e "  ${C_GRAY}  2. run:  cloud k8s --deep           — the text report${C_OFF}"
    echo -e "  ${C_GRAY}  3. header menu ▸ Kubernetes, then Analyze with:${C_OFF}"
    echo -e "  ${C_GRAY}             cloud k8s --deep --json  — feeds the path engine${C_OFF}"
    echo ""
}

cmd_report() {
    local peer; peer="$(pod_peer_id || true)"
    [ -n "$peer" ] || { bad "no foothold pod — ./scripts/k8s-demo.sh start"; exit 1; }
    say "asking ${peer:0:16}… for the deep report (this takes ~20s: 166 access reviews)"
    curl -s -m 180 -X POST "http://127.0.0.1:${PORT_A}/api/exec" \
        -H 'Content-Type: application/json' \
        -d "{\"id\":\"$peer\",\"command\":\"cloud k8s --deep\",\"timeout\":170}" \
      | python3 -c 'import json,sys; print(json.load(sys.stdin).get("output",""))'
}

cmd_status() {
    if kind get clusters 2>/dev/null | pmatch -x "$CLUSTER"; then
        ok "kind cluster $CLUSTER exists"
    else
        bad "no kind cluster $CLUSTER"; return 0
    fi
    kubectl --context "$KCTX" get pods -n payments -n platform >/dev/null 2>&1 || true
    kubectl --context "$KCTX" get pods -A 2>/dev/null \
        | grep -E "payments|platform" | sed 's/^/  /' || say "no demo pods"
    local peer; peer="$(pod_peer_id || true)"
    [ -n "$peer" ] && ok "pod peer ${peer:0:20}…" || bad "the pod has no peer id yet"
}

cmd_stop() {
    if kind get clusters 2>/dev/null | pmatch -x "$CLUSTER"; then
        kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
        ok "cluster $CLUSTER deleted"
    else
        say "no cluster to delete"
    fi
    "$DOCKER" image rm -f "$IMG" >/dev/null 2>&1 || true
}

# WHAT THE SECOND IDENTITY BUYS, measured on this cluster.
#
# The foothold cannot list rolebindings, so it cannot see that ci-runner is
# cluster-admin — its own report says "Enumeration was blind in places" rather
# than inferring a path it has no evidence for. The auditor's inventory supplies
# exactly that missing half, and /api/k8s/analyze takes it as a second report:
#
#                        attacker only    + auditor inventory
#   graph nodes          32               760
#   graph edges          35               2284
#   reachable            17               568
#   paths                1                4
#   findings             3                153
#
# And the path designed into the cluster appears: "schedule a pod with
# serviceAccountName: ci-runner in payments…". That is the whole argument for
# --reviewer, in two numbers.
cmd_analyze() {
    local off rev
    off="$(pod_peer_id || true)"; rev="$(reviewer_peer_id || true)"
    [ -n "$off" ] || { bad "no foothold pod — $0 start"; exit 1; }
    say "collecting the attacker's view (${off:0:16}…)"
    exec_json "$off" "cloud k8s --deep --json" > /tmp/rd-k8s-off.json
    if [ -n "$rev" ]; then
        say "collecting the auditor's inventory (${rev:0:16}…)"
        exec_json "$rev" "cloud k8s --deep --reviewer --json" > /tmp/rd-k8s-rev.json
    fi
    python3 - "$PORT_A" <<'PYEOF'
import json, sys, urllib.request
port = sys.argv[1]
def rd(p):
    t = open(p).read().strip()
    if not t or t.startswith('[cmd:'):
        return None
    try:
        return json.loads(t)
    except Exception:
        return None
off = rd('/tmp/rd-k8s-off.json')
rev = rd('/tmp/rd-k8s-rev.json')
if off is None:
    print("  the attacker's report did not come back — see the signing-key note in this script's header")
    raise SystemExit(1)
def analyse(body):
    req = urllib.request.Request('http://127.0.0.1:%s/api/k8s/analyze' % port,
        data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
    a = json.load(urllib.request.urlopen(req, timeout=120))
    if a.get('error'):
        raise SystemExit('  analyse failed: ' + a['error'])
    g = a.get('graph') or {}
    an = a.get('analysis') or {}
    return (len(g.get('nodes') or []), len(g.get('edges') or []),
            len(a.get('reach') or {}), an.get('paths') or [], an.get('findings') or [])
na, ea, ra, pa, fa = analyse({'report': off})
if rev is None:
    print("  attacker only: %d nodes, %d edges, %d paths, %d findings" % (na, ea, len(pa), len(fa)))
    print("  (no auditor report — the audit-scanner pod is not answering)")
    raise SystemExit(0)
nb, eb, rb, pb, fb = analyse({'report': off, 'inventory': rev})
print("                       attacker only    + auditor inventory")
for label, x, y in (("graph nodes", na, nb), ("graph edges", ea, eb),
                    ("reachable", ra, rb), ("paths", len(pa), len(pb)),
                    ("findings", len(fa), len(fb))):
    print("  %-20s %-16d %d" % (label, x, y))
print("")
print("  paths with the auditor's inventory:")
for p in pb[:6]:
    # `summary` is the field the path engine fills; goal/cost/hops say where it
    # leads and what it costs. Checking only title/name printed four blank lines.
    print("     · %-62s  → %s (%s hops)" % (
        str(p.get('summary') or '')[:62], p.get('goal') or '?', p.get('hops') or '?'))
PYEOF
}

case "${1:-start}" in
    start)  cmd_start ;;
    analyze|analyse) cmd_analyze ;;
    stop)   cmd_stop ;;
    status) cmd_status ;;
    report) cmd_report ;;
    *) echo "usage: $0 [start|stop|status|report|analyze]"; exit 1 ;;
esac
