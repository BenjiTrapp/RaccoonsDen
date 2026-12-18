package bandit

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

// MaxFwd mirrors MAX_FWD in bandit-src/core/entry.c: the implant will hash a
// presented token at most this many times looking for its current head. It is
// the bound that keeps a lost task from desynchronising the chain permanently,
// and it is also the bound that stops the check being turned into a hashing
// DoS. A handler must never skip more than MaxLostTasks tokens at once.
const MaxFwd = 64

// MaxLostTasks is what MaxFwd means to an operator. After k tokens are lost,
// the next one presented is k+1 hash steps from the implant's head, and the
// implant searches j in 1..MaxFwd — so the tolerable run of lost tasks is
// MaxFwd-1, not MaxFwd. The off-by-one is easy to get wrong in both directions
// and TestMaxLostTasksIsDocumented pins it.
const MaxLostTasks = MaxFwd - 1

// DefaultChainLen is the default number of tasks a chain can carry. 4096 costs
// 4096 SHA-256 operations to compute the root (microseconds) and 128 KiB if a
// handler decides to memoise it.
const DefaultChainLen = 4096

// Chain is the C3 tasking-authority ladder.
//
//	T[0] = seed,  T[i+1] = SHA256(T[i]),  baked head = T[N]
//
// Task k reveals T[N-k]. The seed is the operator's secret and never leaves the
// handler; the implant only ever carries a SPENT head.
//
// Chain is not safe for concurrent use: tasking a single agent is sequential by
// construction, which is the point of the scheme.
type Chain struct {
	seed [32]byte
	n    int
	used int
}

// NewChain creates a chain of length n with a fresh random seed.
func NewChain(n int) (*Chain, error) {
	if n <= 0 {
		n = DefaultChainLen
	}
	if n > 1<<22 {
		return nil, fmt.Errorf("bandit: chain length %d is absurd", n)
	}
	c := &Chain{n: n}
	if _, err := rand.Read(c.seed[:]); err != nil {
		return nil, fmt.Errorf("bandit: chain seed: %w", err)
	}
	return c, nil
}

// ChainFromSeed restores a chain. `used` is how many tokens have already been
// spent; a handler that loses this number must NOT guess low — replaying a
// spent token is refused by the implant and the task is simply lost.
func ChainFromSeed(seed [32]byte, n, used int) (*Chain, error) {
	if n <= 0 || used < 0 || used > n {
		return nil, fmt.Errorf("bandit: invalid chain state n=%d used=%d", n, used)
	}
	return &Chain{seed: seed, n: n, used: used}, nil
}

// Seed returns the chain secret. Callers must treat it as key material: it is
// the whole tasking authority for every Bandit built from this chain.
func (c *Chain) Seed() [32]byte { return c.seed }

// Len and Used describe the chain's position.
func (c *Chain) Len() int  { return c.n }
func (c *Chain) Used() int { return c.used }

// Remaining is how many tasks are left before the chain must be re-seeded.
func (c *Chain) Remaining() int { return c.n - c.used }

// at returns T[i].
func (c *Chain) at(i int) [32]byte {
	h := c.seed
	for k := 0; k < i; k++ {
		h = sha256.Sum256(h[:])
	}
	return h
}

// Head returns T[N], the value baked into the implant.
func (c *Chain) Head() [32]byte { return c.at(c.n) }

// Next returns the token for the next task and advances the chain. The token
// becomes worthless the moment the implant has seen it.
func (c *Chain) Next() ([32]byte, error) {
	if c.used >= c.n {
		return [32]byte{}, fmt.Errorf("bandit: chain exhausted after %d tasks — "+
			"re-seed and rebuild, or re-key the agent through a module", c.n)
	}
	c.used++
	return c.at(c.n - c.used), nil
}

// Expect returns what the implant's head should be after `used` tokens have
// been spent. A handler uses it to answer "where does this agent think it is".
func (c *Chain) Expect(used int) ([32]byte, error) {
	if used < 0 || used > c.n {
		return [32]byte{}, fmt.Errorf("bandit: used=%d out of range", used)
	}
	return c.at(c.n - used), nil
}

// VerifyAdvance reproduces the implant's own check, so a handler can tell
// whether a token it is about to send will be accepted BEFORE sending it. It
// returns the number of hash steps (1 is the normal case) or an error.
func VerifyAdvance(head, token [32]byte) (int, error) {
	h := token
	for j := 1; j <= MaxFwd; j++ {
		h = sha256.Sum256(h[:])
		if subtle.ConstantTimeCompare(h[:], head[:]) == 1 {
			return j, nil
		}
	}
	return 0, fmt.Errorf("bandit: token does not chain to this head within %d steps", MaxFwd)
}

// ChainStateB64 serialises a chain for the engagement store. The seed is
// included, so the blob is key material and must be stored encrypted — the
// engagement store already is.
func (c *Chain) ChainStateB64() string {
	b := make([]byte, 32+8)
	copy(b, c.seed[:])
	putU32(b[32:], uint32(c.n))
	putU32(b[36:], uint32(c.used))
	return base64.StdEncoding.EncodeToString(b)
}

// ChainFromStateB64 is the inverse of ChainStateB64.
func ChainFromStateB64(s string) (*Chain, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("bandit: chain state: %w", err)
	}
	if len(b) != 40 {
		return nil, fmt.Errorf("bandit: chain state is %d bytes, want 40", len(b))
	}
	var seed [32]byte
	copy(seed[:], b[:32])
	return ChainFromSeed(seed, int(getU32(b[32:])), int(getU32(b[36:])))
}
