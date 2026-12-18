package polling

import (
	"math"
	"sort"
	"testing"
	"time"
)

// TestHumanDelayDistribution asserts the log-normal shaping: never below base,
// never above the cap, a median close to base, and a heavy tail (95th pct well
// above base). This is the property that distinguishes it from uniform/bi-modal.
func TestHumanDelayDistribution(t *testing.T) {
	base := 30 * time.Second
	sched := DefaultHumanSchedule()
	const n = 10000
	samples := make([]float64, 0, n)
	for i := 0; i < n; i++ {
		d := humanDelay(base, 14, 0, 0, sched) // 14:00 => office hours (×1)
		samples = append(samples, float64(d)/float64(base))
	}

	for _, s := range samples {
		if s < 1.0 {
			t.Fatalf("sample below base: %f", s)
		}
		if s > defaultHumanMaxMul+0.01 {
			t.Fatalf("sample above cap: %f", s)
		}
	}

	sort.Float64s(samples)
	median := samples[n/2]
	if median < 0.9 || median > 2.0 {
		t.Errorf("median too far from base: %f (want ~1.0)", median)
	}
	p95 := samples[int(float64(n)*0.95)]
	if p95 < 2.0 {
		t.Errorf("95th percentile too tight (no heavy tail): %f", p95)
	}
	// Sanity: the mean multiplier of a σ=0.6 half-folded log-normal is > 1.
	var sum float64
	for _, s := range samples {
		sum += s
	}
	if mean := sum / n; mean <= 1.0 {
		t.Errorf("mean multiplier %f should exceed 1.0", mean)
	}
}

// TestHumanDelaySigmaWidens confirms a larger σ produces a heavier tail (a wider
// spread of multipliers) — the operator's stealth/aggression knob.
func TestHumanDelaySigmaWidens(t *testing.T) {
	base := 30 * time.Second
	sched := DefaultHumanSchedule()
	p95 := func(sigma float64) float64 {
		const n = 8000
		s := make([]float64, 0, n)
		for i := 0; i < n; i++ {
			s = append(s, float64(humanDelay(base, 14, sigma, 0, sched))/float64(base))
		}
		sort.Float64s(s)
		return s[int(float64(n)*0.95)]
	}
	tight, wide := p95(0.3), p95(0.9)
	if wide <= tight {
		t.Errorf("σ=0.9 p95 (%f) should exceed σ=0.3 p95 (%f)", wide, tight)
	}
}

// TestHumanDelayMaxMulCap verifies the hard cap bounds even extreme draws.
func TestHumanDelayMaxMulCap(t *testing.T) {
	base := 10 * time.Second
	const maxMul = 4.0
	sched := HumanSchedule{} // disabled schedule => no extra scaling
	for i := 0; i < 20000; i++ {
		d := humanDelay(base, 14, 1.2, maxMul, sched) // wide σ to stress the tail
		if d > time.Duration(float64(base)*maxMul)+time.Millisecond {
			t.Fatalf("delay %v exceeded cap %v", d, time.Duration(float64(base)*maxMul))
		}
		if d < base {
			t.Fatalf("delay %v below base", d)
		}
	}
}

// TestHumanScheduleScaling checks the office/sleep/shoulder windows, including a
// window that wraps midnight, reproduce the intended multipliers.
func TestHumanScheduleScaling(t *testing.T) {
	s := DefaultHumanSchedule() // work 8-20, sleep 22-6
	cases := []struct {
		hour int
		want float64
	}{
		{14, 1.0}, // office
		{9, 1.0},  // office
		{3, 2.0},  // sleep (wraps midnight)
		{23, 2.0}, // sleep
		{7, 1.5},  // shoulder (06-08)
		{21, 1.5}, // shoulder (20-22)
		{6, 1.5},  // exactly sleep-end => shoulder
		{22, 2.0}, // exactly sleep-start => sleep
		{8, 1.0},  // exactly work-start => office
		{20, 1.5}, // exactly work-end => shoulder
	}
	for _, c := range cases {
		if got := s.scale(c.hour); got != c.want {
			t.Errorf("scale(%d) = %v, want %v", c.hour, got, c.want)
		}
	}

	// A fully-unset schedule disables scaling (every hour ×1).
	var off HumanSchedule
	for h := 0; h < 24; h++ {
		if got := off.scale(h); got != 1.0 {
			t.Errorf("disabled schedule scale(%d) = %v, want 1.0", h, got)
		}
	}
}

// TestHumanScheduleNightSlowsBeacon confirms sleep hours actually push every
// sample above the office-hours floor.
func TestHumanScheduleNightSlowsBeacon(t *testing.T) {
	base := 30 * time.Second
	s := DefaultHumanSchedule()
	for i := 0; i < 500; i++ {
		if d := humanDelay(base, 3, 0, 0, s); d < 2*base { // 03:00 sleep => ×2
			t.Fatalf("night sample %v below 2×base", d)
		}
	}
}

// TestHumanTimerBurst exercises the burst state machine: with burst on we see a
// run of sub-second/near-second polls (a burst), which never happens with burst
// off (every sample is ≥ base there).
func TestHumanTimerBurst(t *testing.T) {
	base := 30 * time.Second
	sched := DefaultHumanSchedule()

	off := NewHumanTimer(0, 0, sched, false)
	for i := 0; i < 2000; i++ {
		if d := off.Next(base, 14); d < base {
			t.Fatalf("burst-off timer produced %v below base %v", d, base)
		}
	}

	on := NewHumanTimer(0, 0, sched, true)
	sawBurst := false
	for i := 0; i < 4000; i++ {
		if d := on.Next(base, 14); d < base {
			// A delay below base can only come from a burst interval.
			if d > 3*time.Second+time.Millisecond {
				t.Fatalf("burst interval %v exceeds documented 3s ceiling", d)
			}
			sawBurst = true
		}
	}
	if !sawBurst {
		t.Error("burst-on timer never produced a burst interval in 4000 polls")
	}
}

// TestCryptoNormalSample sanity-checks the Box–Muller normal: mean ≈ 0, stddev
// ≈ 1 over a large sample (loose bounds — this is a smoke test, not a KAT).
func TestCryptoNormalSample(t *testing.T) {
	const n = 50000
	var sum, sumSq float64
	for i := 0; i < n; i++ {
		z := cryptoNormalSample()
		sum += z
		sumSq += z * z
	}
	mean := sum / n
	std := math.Sqrt(sumSq/n - mean*mean)
	if math.Abs(mean) > 0.05 {
		t.Errorf("normal mean %f not ≈ 0", mean)
	}
	if std < 0.9 || std > 1.1 {
		t.Errorf("normal stddev %f not ≈ 1", std)
	}
}

// TestCryptoRandFloat64Range confirms the uniform stays in [0,1).
func TestCryptoRandFloat64Range(t *testing.T) {
	for i := 0; i < 10000; i++ {
		if v := cryptoRandFloat64(); v < 0 || v >= 1 {
			t.Fatalf("cryptoRandFloat64 = %f, out of [0,1)", v)
		}
	}
}
