//go:build windows

package host

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows"
)

// IsElevated reports whether the process holds an elevated token. Release
// builds carry a requireAdministrator manifest, so this is true from launch;
// the check is the runtime fallback for unsigned development builds.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// ElevationArgs builds a PowerShell Start-Process -Verb RunAs relaunch.
func ElevationArgs(exe string, args []string) []string {
	var argList string
	if len(args) > 0 {
		quoted := make([]string, len(args))
		for i, arg := range args {
			quoted[i] = quotePowerShell(arg)
		}
		argList = " -ArgumentList @(" + strings.Join(quoted, ",") + ")"
	}
	script := "Start-Process -FilePath " + quotePowerShell(exe) + argList + " -Verb RunAs"
	return []string{"powershell.exe", "-NoLogo", "-NoProfile", "-Command", script}
}

func quotePowerShell(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// EnsureElevated relaunches the host through UAC when the token is not
// elevated. handled=true means the parent should exit.
func EnsureElevated(args []string) (bool, error) {
	if IsElevated() {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("host: resolve executable: %w", err)
	}
	argv := ElevationArgs(exe, args)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("host: UAC relaunch failed: %w", err)
	}
	return true, nil
}
