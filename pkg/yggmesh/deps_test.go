package yggmesh

import (
	"os/exec"
	"strings"
	"testing"
)

const (
	yggCore    = "github.com/yggdrasil-network/yggdrasil-go/src/core"
	yggAddress = "github.com/yggdrasil-network/yggdrasil-go/src/address"
)

// goListDeps returns the transitive import closure of the given packages.
func goListDeps(t *testing.T, args ...string) []string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	cmd := exec.Command(goBin, append([]string{"list", "-deps"}, args...)...)
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.Fields(string(out))
}

func anyContains(pkgs []string, needle string) (string, bool) {
	for _, p := range pkgs {
		if strings.Contains(p, needle) {
			return p, true
		}
	}
	return "", false
}

// The mesh imports only src/core and src/address. Everything below arrives
// exclusively through src/tun, src/multicast, src/ipv6rwc or the upstream cmd/,
// so its presence means one of those has been pulled in.
func TestYggImportsStayOutOfTheKernel(t *testing.T) {
	forbidden := []string{
		"golang.zx2c4.com/wireguard", "golang.zx2c4.com/wintun",
		"vishvananda/netlink", "vishvananda/netns",
		"kardianos/minwinsvc", "cheggaaa/pb", "olekukonko/tablewriter",
		"suah.dev/protect",
		"yggdrasil-network/yggdrasil-go/src/tun",
		"yggdrasil-network/yggdrasil-go/src/multicast",
		"yggdrasil-network/yggdrasil-go/src/ipv6rwc",
	}
	deps := goListDeps(t, yggCore, yggAddress)
	for _, f := range forbidden {
		if p, bad := anyContains(deps, f); bad {
			t.Errorf("forbidden dependency %q reached via %s", f, p)
		}
	}
}

// Without the meshalt tag the default rascal must be unchanged.
func TestYggAbsentWithoutTheTag(t *testing.T) {
	deps := goListDeps(t, "./rascal")
	for _, f := range []string{"yggdrasil-network", "Arceliar/"} {
		if p, bad := anyContains(deps, f); bad {
			t.Errorf("%q present in untagged ./rascal closure: %s", f, p)
		}
	}
}

// With the tag the rascal carries the mesh for real: src/core and src/address
// reach it through pkg/node, not through an anchor import in a test.
func TestYggPresentWithTheTag(t *testing.T) {
	deps := goListDeps(t, "-tags", "meshalt", "./rascal")
	for _, want := range []string{yggCore, yggAddress} {
		found := false
		for _, p := range deps {
			if p == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s missing from the meshalt ./rascal closure", want)
		}
	}
}
