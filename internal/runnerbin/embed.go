//go:build embedrunner

package runnerbin

import _ "embed"

var (
	//go:embed bin/airlock-runner-linux-amd64
	amd64 []byte
	//go:embed bin/airlock-runner-linux-arm64
	arm64 []byte
)

func init() {
	embedded["amd64"] = amd64
	embedded["arm64"] = arm64
}
