package reconcmd

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

func TestViaDialsTheChainInTheOperatorsOrder(t *testing.T) {
	var gotHops []string
	var gotAddr string
	v := &Via{Dial: func(_ context.Context, hops []string, addr string) (net.Conn, error) {
		gotHops, gotAddr = hops, addr
		return nil, errors.New("stop here")
	}}
	hops, err := v.hops(" B , A ,, C ")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = v.smbDialer(hops)(context.Background(), "dc:445")
	if want := []string{"B", "A", "C"}; !reflect.DeepEqual(gotHops, want) || gotAddr != "dc:445" {
		t.Errorf("Dial got hops %v to %q, want %v to dc:445: reordering the chain changes which peer makes the real connection", gotHops, gotAddr, want)
	}
}

func TestViaValidateRunsBeforeAnyDial(t *testing.T) {
	dialled := false
	v := &Via{
		Dial:     func(context.Context, []string, string) (net.Conn, error) { dialled = true; return nil, nil },
		Validate: func([]string) error { return errors.New("bad id") },
	}
	if _, err := v.hops("A"); err == nil {
		t.Error("a chain Validate rejected was accepted: a bad peer id would surface only after the target set was built")
	}
	if dialled {
		t.Error("Dial ran for a rejected chain")
	}
}

func TestViaRefusesWithoutAMeshAndAllowsDirect(t *testing.T) {
	var none *Via
	if _, err := none.hops("A"); !errors.Is(err, ErrNoMesh) {
		t.Errorf("--via with no mesh: err = %v, want ErrNoMesh", err)
	}
	if hops, err := none.hops(""); hops != nil || err != nil {
		t.Errorf("no --via: hops=%v err=%v, want a direct connection", hops, err)
	}
}
