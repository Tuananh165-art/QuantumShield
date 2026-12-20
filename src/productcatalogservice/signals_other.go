//go:build !unix

package main

import "os"

func catalogReloadSignals() (<-chan os.Signal, os.Signal) {
	return nil, nil
}
