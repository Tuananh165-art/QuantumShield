package main

import (
	"runtime"
	"testing"
)

func TestCatalogReloadSignalSupportMatchesPlatform(t *testing.T) {
	signals, enableSignal := catalogReloadSignals()
	if runtime.GOOS == "windows" {
		if signals != nil || enableSignal != nil {
			t.Fatal("catalog reload signals must be disabled on Windows")
		}
		return
	}
	if signals == nil || enableSignal == nil {
		t.Fatal("catalog reload signals must be registered on Unix")
	}
}
