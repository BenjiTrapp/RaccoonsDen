package capmod

import (
	"net"
	"time"
)

// SealModuleWith exposes the deterministic-nonce seal to this package's tests
// and to the conformance-vector emitter, which needs byte-comparable envelopes
// for a second implementation to be tested against. It lives in a _test.go file
// on purpose: production code cannot import it, so nothing can reach a
// caller-chosen nonce by accident. Reusing a nonce under one key breaks
// AES-GCM; the exported SealModule always draws a fresh one.
var SealModuleWith = sealModuleWith

// IsResultFrame exposes the agent's sort of a module->agent frame (result, or
// host-service traffic) so the conformance test can check the committed
// invocation vectors without a running module.
var IsResultFrame = isResultFrame

// CachedBlob returns the slice the cache actually holds for id, aliased and not
// copied, or nil if there is none. Tests use it to corrupt a cached blob in
// place, which is what the re-verify rule has to survive.
func CachedBlob(c *Cache, id ModuleID) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.blobs[id]
}

// EvictIfUnchanged and PutCached let a test stage the race the guard exists for:
// a Get reads a bad entry, a concurrent Get replaces it, then the first Get
// evicts. Doing that with real goroutines would be timing-dependent.
func EvictIfUnchanged(c *Cache, id ModuleID, bad []byte) bool { return c.evictIfUnchanged(id, bad) }

func PutCached(c *Cache, id ModuleID, blob []byte) {
	c.mu.Lock()
	c.blobs[id] = blob
	c.mu.Unlock()
}

// SetHostPatience shortens how long the runner waits for a stuck Host method
// once the module has ended, so a test of the abandonment path takes
// milliseconds. It returns a function that restores the real value.
func SetHostPatience(d time.Duration) (restore func()) {
	old := hostPatience
	hostPatience = d
	return func() { hostPatience = old }
}

// DialID returns the id a connection from Agent.MeshDial carries on the wire,
// so a test can say "this is the second dial" rather than infer it.
func DialID(c net.Conn) uint32 { return c.(*DialConn).id }
