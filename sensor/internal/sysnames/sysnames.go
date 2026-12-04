// Package sysnames names every syscall number of the architecture the sensor is
// built for, as golang.org/x/sys numbers them: a followed process makes calls the
// traced classes never see.
package sysnames

//go:generate go run gen.go

import "strconv"

// Name is the call's name, or syscall_<n> for a number the table does not have.
func Name(nr uint32) string {
	if name, ok := names[nr]; ok {
		return name
	}
	return "syscall_" + strconv.FormatUint(uint64(nr), 10)
}
