package keyderiv

import "testing"

// resetSalt restores the default (empty override) salt state. White-box: only the
// keyderiv package can touch deploymentSalt, so salt tests live in-package.
func resetSalt() { deploymentSalt = "" }

func TestDeploymentSalt_ChangesDerivation(t *testing.T) {
	resetSalt()
	defer resetSalt()

	base := Key32("mesh-psk", "envelope")

	deploymentSalt = "engagement-A"
	a := Key32("mesh-psk", "envelope")
	if a == base {
		t.Fatal("a per-deployment salt must change the derived key")
	}

	// Same PSK+label under the same salt is still deterministic.
	if a2 := Key32("mesh-psk", "envelope"); a2 != a {
		t.Fatal("derivation must stay deterministic under a fixed salt")
	}
}

func TestDeploymentSalt_DistinctSaltsAreIndependent(t *testing.T) {
	resetSalt()
	defer resetSalt()

	deploymentSalt = "engagement-A"
	a := Key32("shared-psk", "swarm")
	deploymentSalt = "engagement-B"
	b := Key32("shared-psk", "swarm")
	if a == b {
		t.Fatal("the same PSK under different deployment salts must yield different keys")
	}
}

func TestMasterKey_CacheKeyedBySalt(t *testing.T) {
	resetSalt()
	defer resetSalt()

	deploymentSalt = "salt-1"
	k1 := masterKey("psk")
	deploymentSalt = "salt-2"
	k2 := masterKey("psk")
	if k1 == k2 {
		t.Fatal("cache must be keyed by (salt, psk): a salt change must not return the stale master key")
	}
	// Returning to salt-1 must reproduce the original cached value.
	deploymentSalt = "salt-1"
	if again := masterKey("psk"); again != k1 {
		t.Fatal("master key under a previously-seen salt must be reproducible")
	}
}

func TestSetSalt_EmptyIsNoOp(t *testing.T) {
	resetSalt()
	defer resetSalt()

	deploymentSalt = "baked-in"
	SetSalt("") // must not wipe a salt already in force
	if deploymentSalt != "baked-in" {
		t.Fatal("SetSalt(\"\") must be a no-op so an unset flag cannot clobber a baked salt")
	}
	SetSalt("runtime")
	if deploymentSalt != "runtime" {
		t.Fatal("SetSalt with a non-empty value must override the salt")
	}
}

func TestEffectiveSalt_DefaultsToAppSalt(t *testing.T) {
	resetSalt()
	defer resetSalt()
	if string(effectiveSalt()) != string(appSalt) {
		t.Fatal("with no override, effectiveSalt must be the fixed app default")
	}
}
