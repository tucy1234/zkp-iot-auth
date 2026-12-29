//go:build !linux

package main

import (
	"log"
	"time"
)

// The measurements of CPU time and memory need Linux. On Windows and macOS,
// run the benchmark inside Docker (see README).
func init() { log.Fatal("bench needs Linux; run it with Docker, see README") }

func cpuTime() time.Duration { return 0 }
func peakMemory() string     { return "" }
