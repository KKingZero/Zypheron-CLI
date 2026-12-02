package fixtures

import (
	"crypto/tls"
	"os/exec"
)

func badBash(cmd string) {
	// ruleid: zypheron-go-bash-c
	exec.Command("bash", "-c", cmd)
}

func okArgv(tool string, args ...string) {
	// ok: zypheron-go-bash-c
	exec.Command(tool, args...)
}

func badTLS() *tls.Config {
	// ruleid: zypheron-go-insecure-skip-verify
	return &tls.Config{InsecureSkipVerify: true}
}

func okTLS() *tls.Config {
	// ok: zypheron-go-insecure-skip-verify
	return &tls.Config{InsecureSkipVerify: false}
}
