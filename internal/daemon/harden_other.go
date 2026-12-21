//go:build !linux

package daemon

func hardenProcess() error { return nil }
