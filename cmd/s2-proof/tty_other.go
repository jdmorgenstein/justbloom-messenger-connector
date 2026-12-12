//go:build !darwin

package main

import "os"

// flush: the proof runs on the owner's Mac. Elsewhere it is only built.
func flush(*os.File) {}
