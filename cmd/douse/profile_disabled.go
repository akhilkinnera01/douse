//go:build !profile

package main

func startOptionalProfile() func() {
	return func() {}
}
