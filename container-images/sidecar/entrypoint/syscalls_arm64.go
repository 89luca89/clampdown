// SPDX-License-Identifier: GPL-3.0-only

//go:build linux && arm64

package main

var legacyInterceptedSyscalls []uint32

func dispatchLegacyPathSyscall(
	_ int32,
	_ *seccompNotif,
	_ *seccompNotifResp,
	_ uint32,
	_ map[string]bool,
	_ string,
	_ int,
) bool {
	return false
}
