//go:build !stark

package main

import "zkpauth/stark"

func starkTarget() *target {
	_, _, err := stark.New(1)
	check(err) // stops with an explanation
	return nil
}
