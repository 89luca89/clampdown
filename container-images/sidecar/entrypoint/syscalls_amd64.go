// SPDX-License-Identifier: GPL-3.0-only

//go:build linux && amd64

package main

import "golang.org/x/sys/unix"

var legacyInterceptedSyscalls = []uint32{
	unix.SYS_OPEN,
	unix.SYS_UNLINK,
	unix.SYS_RMDIR,
	unix.SYS_SYMLINK,
	unix.SYS_LINK,
	unix.SYS_RENAME,
}

func dispatchLegacyPathSyscall(
	nr int32,
	notif *seccompNotif,
	resp *seccompNotifResp,
	pid uint32,
	protected map[string]bool,
	myPIDNS string,
	notifFD int,
) bool {
	switch nr {
	case int32(unix.SYS_OPEN):
		handleOpenAtIdx(notif, resp, pid, myPIDNS, notifFD, 0, 1, "open")
	case int32(unix.SYS_UNLINK):
		handleProtectedPathOp(notif, resp, pid, protected, notifFD, 0, int32(unix.EACCES), "unlink")
	case int32(unix.SYS_RMDIR):
		handleProtectedPathOp(notif, resp, pid, protected, notifFD, 0, int32(unix.EACCES), "rmdir")
	case int32(unix.SYS_SYMLINK):
		handleProtectedPathOp(notif, resp, pid, protected, notifFD, 1, int32(unix.EACCES), "symlink")
	case int32(unix.SYS_LINK):
		checkDualPathProtectedAt(notif, resp, pid, protected, notifFD, 0, 1, "link")
	case int32(unix.SYS_RENAME):
		checkDualPathProtectedAt(notif, resp, pid, protected, notifFD, 0, 1, "rename")
	default:
		return false
	}
	return true
}
