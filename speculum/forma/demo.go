package forma

import _ "embed"

//go:embed examples/digest/main.go
var digestSource string

// DigestSource returns a copy of the exact Go source used by the demo.
func DigestSource() []byte { return []byte(digestSource) }
