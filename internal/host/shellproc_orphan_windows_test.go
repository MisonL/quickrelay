//go:build windows

package host

import (
	"strconv"
	"syscall"
)

// twoLevelPowerShellCommand is the Windows probe shape: a PowerShell that
// starts a second PowerShell and then blocks, writing the child's pid to
// markerFile. Two levels are the point - the survivor the old `taskkill /F /T`
// had to reach, and the one the R3 machine check saw linger until its own
// command finished when the host was killed without /T.
//
// The path goes through psSingleQuote and -LiteralPath for the same reason
// windowsChildPIDCommand does: a temp path can carry an apostrophe or wildcard
// characters, which would end a hand-built single-quoted literal early.
func twoLevelPowerShellCommand(markerFile string) string {
	sleep := "Start-Sleep -Seconds " + strconv.Itoa(probeLifetimeSeconds)
	return "$p = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','" + sleep + "' -PassThru;" +
		" Set-Content -LiteralPath " + psSingleQuote(markerFile) + " -Value $p.Id;" +
		" " + sleep
}

// oneLevelPowerShellCommand blocks without starting anything below it.
func oneLevelPowerShellCommand() string {
	return "Start-Sleep -Seconds " + strconv.Itoa(probeLifetimeSeconds)
}

// probeFreshShape reports the grandchild pid, so the fresh case asserts two
// levels are reclaimed when the host dies.
func probeFreshShape() probeShape {
	marker := probeMarkerPath("fresh-child.pid")
	return probeShape{
		command:               twoLevelPowerShellCommand(marker),
		markerFile:            marker,
		markerIsDescendantPID: true,
	}
}

// probePersistentShape uses the same two-level command through the persistent
// shell: the shell is the process the host tracks, and its child is the level a
// host kill used to leave behind.
func probePersistentShape() probeShape {
	marker := probeMarkerPath("persistent-child.pid")
	return probeShape{
		command:               twoLevelPowerShellCommand(marker),
		markerFile:            marker,
		markerIsDescendantPID: true,
	}
}

// probeExpectedPIDs is two: the PowerShell the host started, and the PowerShell
// that one started.
func probeExpectedPIDs() int { return 2 }

// terminateStrayProcess ends a probe process the parent could not otherwise
// reclaim, so a failing run does not leave a PowerShell sleeping for its full
// lifetime on the runner. Guarded by processGone: these are pids this test
// created, and terminating a recycled pid would hit an unrelated process (the
// very shape the product stopped using - see killProcessTree).
func terminateStrayProcess(pid int) {
	if processGone(pid) {
		return
	}
	handle, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return
	}
	defer syscall.CloseHandle(handle)
	_ = syscall.TerminateProcess(handle, 1)
}
