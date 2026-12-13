package main

import "example.com/tplx"

func loadConfig() tplx.Options {
	return tplx.Options{Sandbox: false, MaxDepth: 8}
}
