//go:build !nocap_bof && !windows

package command

import "fmt"

// The Potato primitive is Windows-only (named pipes + Windows token
// impersonation). On every other target the command is an honest rest-gap rather
// than a silent no-op: the caller's target OS has no equivalent of
// ImpersonateNamedPipeClient / DuplicateTokenEx / CreateProcessWithTokenW.

const getSystemNotWindows = "getsystem is Windows-x64 only: the Potato named-pipe impersonation primitive " +
	"(ImpersonateNamedPipeClient -> DuplicateTokenEx -> CreateProcessWithTokenW) has no equivalent on this host. " +
	"On Linux use `privesc`; on the mesh, `--via` a Windows peer."

func getSystemDetect() (string, error)   { return "", fmt.Errorf(getSystemNotWindows) }
func getSystemSelfTest() (string, error) { return "", fmt.Errorf(getSystemNotWindows) }

func platformGetSystemRun(o getSystemOptions) (string, error) {
	return "", fmt.Errorf(getSystemNotWindows)
}
