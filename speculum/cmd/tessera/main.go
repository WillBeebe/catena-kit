// Command tessera makes local, auditable owner and witness pins.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/WillBeebe/catena-kit/speculum"
	"github.com/WillBeebe/catena-kit/speculum/tessera"
)

const usage = `usage: tessera demo
       tessera keygen --dir FRESH --label LABEL
       tessera pair --owner FILE --owner-id ID --witness FILE --witness-id ID --out FILE
       tessera verify --pair FILE --pair-sha256 HEX
       tessera rotate --pair FILE --pair-sha256 HEX --role owner|witness --replacement FILE --replacement-id ID --out FILE`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Println(usage)
			return
		}
		fmt.Fprintln(os.Stderr, "tessera:", err)
		os.Exit(1)
	}
}

func run(args []string, w io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	if args[0] == "--help" || args[0] == "-h" {
		return flag.ErrHelp
	}
	flags := flag.NewFlagSet("tessera "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var dir, label, owner, ownerID, witness, witnessID, out, pair, pin, role, replacement, replacementID string
	required := 0
	bind := func(name string, dest *string) {
		required++
		flags.Func(name, name, func(value string) error {
			if value == "" || *dest != "" {
				return fmt.Errorf("--%s requires one nonempty value", name)
			}
			*dest = value
			return nil
		})
	}
	switch args[0] {
	case "demo":
	case "keygen":
		bind("dir", &dir)
		bind("label", &label)
	case "pair":
		bind("owner", &owner)
		bind("owner-id", &ownerID)
		bind("witness", &witness)
		bind("witness-id", &witnessID)
		bind("out", &out)
	case "rotate", "verify":
		bind("pair", &pair)
		bind("pair-sha256", &pin)
		if args[0] == "rotate" {
			bind("role", &role)
			bind("replacement", &replacement)
			bind("replacement-id", &replacementID)
			bind("out", &out)
		}
	default:
		return errors.New(usage)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NFlag() != required || flags.NArg() != 0 {
		return errors.New(usage)
	}
	var p tessera.Pair
	var err error
	switch args[0] {
	case "keygen":
		priv, pub, err := speculum.GenerateKeyPair(label, time.Now())
		if err != nil {
			return err
		}
		if err = os.Mkdir(dir, 0700); err != nil {
			return err
		}
		if err = speculum.WriteKeyPair(filepath.Join(dir, "private.json"), filepath.Join(dir, "public.json"), priv, pub, false); err != nil {
			return err
		}
		return report(w, "Generated a local identity. Share only public.json.", map[string]string{"public_id": pub.Public.ID()})
	case "pair":
		a, err := speculum.LoadPublicKey(owner)
		if err != nil {
			return err
		}
		b, err := speculum.LoadPublicKey(witness)
		if err != nil {
			return err
		}
		p, err = tessera.NewPair(a.Public, ownerID, b.Public, witnessID)
		if err != nil {
			return err
		}
	case "verify", "rotate":
		wire, err := readPair(pair)
		if err != nil {
			return err
		}
		if args[0] == "verify" {
			p, err = tessera.Verify(wire, pin)
		} else {
			newKey, loadErr := speculum.LoadPublicKey(replacement)
			if loadErr != nil {
				return loadErr
			}
			p, err = tessera.Rotate(wire, pin, role, newKey.Public, replacementID)
		}
		if err != nil {
			return err
		}
	case "demo":
		p, err = demo()
		if err != nil {
			return err
		}
	}
	wire, newPin, err := p.Marshal()
	if err != nil {
		return err
	}
	if out != "" {
		if err := writePair(out, wire); err != nil {
			return err
		}
	}
	result := map[string]string{"owner_id": p.Owner.ID(), "witness_id": p.Witness.ID(), "pair_sha256": newPin}
	summary := "Checked the owner and witness against the retained pair fingerprint."
	switch args[0] {
	case "pair":
		summary = "Pinned distinct owner and witness identities."
	case "rotate":
		summary = "Created a new pair. Adopt its fingerprint explicitly."
		result["previous_pair_sha256"] = pin
		result["replaced_role"] = role
	case "demo":
		summary = "Paired two local identities, rotated the witness and rejected the stale pair."
	}
	return report(w, summary, result)
}

func report(w io.Writer, summary string, result map[string]string) error {
	return json.NewEncoder(w).Encode(speculum.AgentReport{Schema: speculum.AgentReportSchema, Project: "tessera", Status: speculum.StatusOK, Summary: summary, Result: result})
}

func readPair(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("require a regular pair file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, actual) {
		return nil, errors.New("pair file changed during open")
	}
	return io.ReadAll(io.LimitReader(f, tessera.MaxPairBytes+1))
}

// Publish a complete, fresh record without following an existing output link.
func writePair(path string, wire []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tessera-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(wire)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(f.Name(), path)
}

func demo() (tessera.Pair, error) {
	var public [3]speculum.PublicKeyFile
	for i, label := range []string{"owner", "first witness", "second witness"} {
		_, pub, err := speculum.GenerateKeyPair(label, time.Now())
		if err != nil {
			return tessera.Pair{}, err
		}
		public[i] = pub
	}
	first, err := tessera.NewPair(public[0].Public, public[0].PublicID, public[1].Public, public[1].PublicID)
	if err != nil {
		return tessera.Pair{}, err
	}
	original, oldPin, err := first.Marshal()
	if err != nil {
		return tessera.Pair{}, err
	}
	next, err := tessera.Rotate(original, oldPin, "witness", public[2].Public, public[2].PublicID)
	if err != nil {
		return tessera.Pair{}, err
	}
	wire, pin, err := next.Marshal()
	if err != nil {
		return tessera.Pair{}, err
	}
	if _, err = tessera.Verify(original, pin); err == nil {
		return tessera.Pair{}, errors.New("stale pair accepted")
	}
	return tessera.Verify(wire, pin)
}
