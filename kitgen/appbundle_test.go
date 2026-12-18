package main

import "testing"

func TestValidateConfig_AppBundleDarwinOnly(t *testing.T) {
	// --app-bundle on a non-darwin target must be rejected.
	err := ValidateConfig(&BuildConfig{OS: "linux", Arch: "amd64", AppBundle: true})
	if err == nil {
		t.Error("expected --app-bundle to be rejected for linux")
	}
	// darwin is accepted.
	if err := ValidateConfig(&BuildConfig{OS: "darwin", Arch: "arm64", AppBundle: true}); err != nil {
		t.Errorf("--app-bundle darwin/arm64 should validate: %v", err)
	}
}

func TestSanitizeBundleWord(t *testing.T) {
	cases := map[string]string{
		"System Update": "systemupdate",
		"Foo-Bar_2":     "foobar2",
		"":              "app",
		"!!!":           "app",
		"MixedCase":     "mixedcase",
	}
	for in, want := range cases {
		if got := sanitizeBundleWord(in); got != want {
			t.Errorf("sanitizeBundleWord(%q) = %q, want %q", in, got, want)
		}
	}
}
