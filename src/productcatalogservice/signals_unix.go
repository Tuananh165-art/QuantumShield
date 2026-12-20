//go:build unix

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func catalogReloadSignals() (<-chan os.Signal, os.Signal) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR1, syscall.SIGUSR2)
	return signals, syscall.SIGUSR1
}
