#!/usr/bin/env bash
# k8s-lab.sh — a deliberately vulnerable Kubernetes cluster for verifying the
# attack-path engine (pkg/k8srecon on the implant, pkg/k8sgraph in the console).
#
# WHY A REAL CLUSTER. A path-finding engine tested only against recorded JSON is
# a set of claims about a shape of data, not about Kubernetes. Every escalation
# primitive in vulnerable-cluster.yaml is planted deliberately and documented, so
# a path the engine reports can be checked against the manifest that created it —
# and a path it MISSES is a measurable gap instead of an opinion.
#
# Runs k3s as a single privileged container (no kind/minikube/kubectl on the
# host), which matches how the rest of this repo's demos work.
#
#   ./scripts/lib/k8s-lab.sh up       start k3s + apply the lab, verify it
#   ./scripts/lib/k8s-lab.sh verify   re-run only the assertions
#   ./scripts/lib/k8s-lab.sh kubectl …  run kubectl against the lab
#   ./scripts/lib/k8s-lab.sh down     remove the container and its network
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


DOCKER="${DOCKER:-/opt/homebrew/bin/docker}"
command -v "$DOCKER" >/dev/null 2>&1 || DOCKER=docker
export DOCKER_HOST="${DOCKER_HOST:-unix:///tmp/rd-docker.sock}"

LAB_NAME="${LAB_NAME:-k8s-lab}"
LAB_NET="${LAB_NET:-k8s-lab-net}"
# Pinned on purpose: the SSAR subresource behaviour below was measured against
# this version, and "latest" would silently move that ground.
K3S_IMAGE="${K3S_IMAGE:-rancher/k3s:v1.31.4-k3s1}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Next to this script, NOT under test/: .gitignore line 11 is a bare `test*`,
# which silently swallows any directory whose name starts with "test" — the
# manifest was committed-but-absent until `git check-ignore` said why. Shared
# target recipes live in scripts/lib/ anyway (see samba-target.sh).
MANIFEST="$REPO_ROOT/scripts/lib/k8s-lab-cluster.yaml"

kc() { "$DOCKER" exec -e KUBECONFIG=/etc/rancher/k3s/k3s.yaml "$LAB_NAME" kubectl "$@"; }

up() {
  if "$DOCKER" ps --format '{{.Names}}' | pmatch -x "$LAB_NAME"; then
    echo "k8s-lab already running"
  else
    "$DOCKER" network create "$LAB_NET" >/dev/null 2>&1 || true
    "$DOCKER" rm -f "$LAB_NAME" >/dev/null 2>&1 || true
    echo "starting $K3S_IMAGE …"
    "$DOCKER" run -d --name "$LAB_NAME" --privileged --network "$LAB_NET" \
      -p 127.0.0.1:6443:6443 \
      -e K3S_KUBECONFIG_OUTPUT=/output/kubeconfig.yaml \
      -e K3S_KUBECONFIG_MODE=666 \
      "$K3S_IMAGE" server \
      --disable=traefik --disable=metrics-server --disable=servicelb \
      --tls-san=127.0.0.1 >/dev/null
  fi

  printf 'waiting for the API server'
  for _ in $(seq 1 60); do
    if kc get nodes >/dev/null 2>&1; then echo " — up"; break; fi
    printf '.'; sleep 2
  done
  kc get nodes >/dev/null 2>&1 || { echo; echo "API server never came up"; exit 1; }

  "$DOCKER" cp "$MANIFEST" "$LAB_NAME:/tmp/lab.yaml" >/dev/null
  kc apply -f /tmp/lab.yaml >/dev/null
  echo "lab applied; waiting for pods"
  kc wait --for=condition=Ready pod -l app=rd-foothold -n rd-foothold --timeout=90s >/dev/null 2>&1 || true
  kc wait --for=condition=Ready pod -l app=rd-prod-api -n rd-prod --timeout=90s >/dev/null 2>&1 || true
  verify
}

# verify asserts the lab is the shape the engine will be judged against. A lab
# that silently drifts turns every later "the engine found this" into noise.
verify() {
  local as="--as=system:serviceaccount:rd-foothold:rd-foothold-sa"
  local fails=0

  chk() { # chk <expected yes|no> <label> <kubectl auth can-i args…>
    local want="$1" label="$2"; shift 2
    local got
    # `kubectl auth can-i` exits 1 when the answer is "no" — which is the
    # EXPECTED answer for half of these checks. Without `|| true` the
    # set -e at the top of this script kills it on its own success path.
    got="$(kc auth can-i "$@" 2>&1 | tail -1 || true)"
    if [ "$got" = "$want" ]; then
      printf '  ok   %-44s %s\n' "$label" "$got"
    else
      printf '  FAIL %-44s got %s, want %s\n' "$label" "$got" "$want"
      fails=$((fails + 1))
    fi
  }

  echo "── the foothold's own permissions"
  chk yes "get pods in its namespace"      get pods -n rd-foothold $as
  chk yes "get pods in rd-prod"            get pods -n rd-prod $as
  # NOTE: `create pods/exec` answers a misleading "no" on kubectl v1.31 — the
  # subresource has to be its own argument. The API's SelfSubjectAccessReview
  # behaves the same way: resource and subresource are SEPARATE fields, which is
  # why the SSAR code must not concatenate them.
  chk yes "create pods/exec in rd-prod"    create pods --subresource=exec -n rd-prod $as

  echo "── and what it must NOT have, or the found paths are a lab artefact"
  chk no  "list namespaces"                list namespaces $as
  chk no  "read secrets in rd-secrets"     get secrets -n rd-secrets $as
  chk no  "create clusterrolebindings"     create clusterrolebindings $as
  chk no  "see the hidden namespace"       get pods -n rd-hidden-ops $as
  chk no  "impersonate serviceaccounts"    impersonate serviceaccounts $as

  echo "── the escalation targets exist (checked AS each identity)"
  chk yes "rd-prod-deployer: create crb"   create clusterrolebindings \
      --as=system:serviceaccount:rd-prod:rd-prod-deployer
  chk yes "rd-hidden-sa: cluster-admin"    get secrets --all-namespaces \
      --as=system:serviceaccount:rd-hidden-ops:rd-hidden-sa
  chk yes "rd-impersonator: impersonate"   impersonate serviceaccounts \
      --as=system:serviceaccount:rd-prod:rd-impersonator
  chk yes "rd-secret-reader: read secrets" get secrets --all-namespaces \
      --as=system:serviceaccount:rd-secrets:rd-secret-reader

  echo
  if [ "$fails" -gt 0 ]; then
    echo "$fails assertion(s) failed — the lab is NOT the shape the engine is judged against"
    exit 1
  fi
  echo "lab verified: the intended chain is reachable"
  echo "  rd-foothold-sa → exec into rd-prod → rd-prod-deployer token → create CRB → cluster-admin"
}

down() {
  "$DOCKER" rm -f "$LAB_NAME" >/dev/null 2>&1 || true
  "$DOCKER" network rm "$LAB_NET" >/dev/null 2>&1 || true
  echo "k8s-lab removed"
}

case "${1:-up}" in
  up)      up ;;
  verify)  verify ;;
  down)    down ;;
  kubectl) shift; kc "$@" ;;
  *) echo "usage: $0 [up|verify|down|kubectl …]"; exit 2 ;;
esac
