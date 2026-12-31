// A module of its own: the generator runs on an OpenBSD VM with the Go that the
// OpenBSD package collection ships, so it must not inherit the parent module's
// go directive.
module github.com/go-openbsd/kernel/wg/abigen

go 1.21
