// kordex-host-executor is installed root-owned on an opted-in Debian 13 host.
package main

import (
	"os"

	"kordex.local/integrations/host-executor"
)

func main() {
	os.Exit(hostexecutor.RunCLI(os.Args[1:], hostexecutor.DefaultConfig, os.Stdin, os.Stdout, os.Stderr))
}
