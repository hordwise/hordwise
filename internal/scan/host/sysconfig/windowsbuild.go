package sysconfig

import "strconv"

// WindowsBuild is the build number at the start of Windows' version: 26100 for "26100.33650". It
// decides which defaults Windows has. 0 if there is none.
func WindowsBuild(version string) int {
	digits := 0
	for digits < len(version) && version[digits] >= '0' && version[digits] <= '9' {
		digits++
	}
	build, _ := strconv.Atoi(version[:digits])
	return build
}
