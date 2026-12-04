// Package testssh holds the T3b integration tests (PLAN §3.1): the real
// bruny.exe, installed under a path with spaces and non-ASCII characters,
// writes the OpenSSH setup with "bruny ssh-config", and the real
// Win32-OpenSSH and Git for Windows ssh/scp clients connect through
// "bruny ssh --stdio" to the fake Bruny server's in-process SSH server.
package testssh
