package main

import "github.com/MisonL/quickrelay/internal/host"

func hostDefaultServerURL() string       { return host.DefaultServerURL }
func setHostDefaultServerURL(url string) { host.DefaultServerURL = url }
