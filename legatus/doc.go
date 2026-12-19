// Package legatus implements a local, offline operator console for the
// WillBeebe Catena agent ecosystem.
//
// Legatus ingests one or more JSON reports conforming to the shared
// "agent-report/v1" schema, tracks input provenance and duplicates, isolates
// invalid or malformed inputs without hiding healthy reports, optionally
// parses and cryptographically verifies embedded signed "nexum/event/v1"
// event-chain and action-expiry metadata using only the Go standard library,
// and renders a standalone, light, responsive, accessible HTML dashboard via
// Go's html/template package with zero network calls, zero external assets,
// and zero raw HTML interpolation.
package legatus
