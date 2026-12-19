// Command testis exchanges work requests and signed reproduction replies.
// It never starts a compiler or chooses a key from a peer's request.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/WillBeebe/catena-kit/speculum"
	"github.com/WillBeebe/catena-kit/speculum/testis"
	"github.com/WillBeebe/nexum/v3/nex"
)

const usage = "usage: testis demo | request | inspect | respond | verify | compare (see README for flags)"

func main() {
	result, err := run(os.Args[1:], time.Now().UTC())
	report := speculum.AgentReport{Schema: speculum.AgentReportSchema, Project: "testis", Status: speculum.StatusOK,
		Summary: "Checked the signed reproduction request.", Result: result}
	code := 0
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		report.Status, report.Summary, report.Result = speculum.StatusError, "Could not verify the reproduction exchange.", map[string]string{"verdict": "unverifiable"}
		code = 1
	} else if r, ok := result.(testis.Result); ok {
		switch r.Verdict {
		case "reproduced":
			report.Summary = "Two pinned signers returned matching artifacts. Both files verified."
		case "signed_mismatch":
			report.Status, report.Summary, code = speculum.StatusAttention, "Valid signatures, different artifacts.", 2
		case "unavailable":
			report.Status, report.Summary, code = speculum.StatusAttention, "Witness reply unavailable.", 3
		default:
			panic("invalid comparison result")
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}

func readRecord(path string, dst any, pin string) error {
	stat, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !stat.Mode().IsRegular() || stat.Size() > 1<<16 {
		return errors.New("expected a small regular JSON file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<16+1))
	if err != nil {
		return err
	}
	if len(b) > 1<<16 || (pin != "" && fmt.Sprintf("%x", sha256.Sum256(b)) != pin) {
		return errors.New("oversized file or incorrect pair fingerprint")
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return err
	}
	canonical, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(b, append(canonical, '\n')) {
		return errors.New("expected canonical JSON with a trailing newline")
	}
	return nil
}

func writePacket(path string, packet nex.SignedPacket) error {
	b, err := json.Marshal(packet)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func run(args []string, now time.Time) (any, error) {
	if len(args) == 0 {
		return nil, errors.New(usage)
	}
	op := args[0]
	if op == "demo" && len(args) == 1 {
		return demo(now)
	}
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	pairPath := fs.String("pair", "", "local Tessera pair")
	pin := fs.String("pair-sha256", "", "independent pair fingerprint")
	source := fs.String("source", "", "locally selected source file")
	recipe := fs.String("recipe", "", "locally selected recipe")
	request := fs.String("request", "", "request file, new for request")
	var key, role, reply, artifact, ownerReply, witnessReply, ownerFile, witnessFile string
	if op == "request" || op == "respond" {
		fs.StringVar(&key, "key", "", "local private key")
	}
	switch op {
	case "request", "inspect":
	case "respond", "verify":
		fs.StringVar(&role, "role", "", "owner or witness")
		fs.StringVar(&reply, "reply", "", "reply file, new for respond")
		if op == "respond" {
			fs.StringVar(&artifact, "artifact", "", "local output file")
		}
	case "compare":
		fs.StringVar(&ownerReply, "owner-reply", "", "signed owner reply")
		fs.StringVar(&witnessReply, "witness-reply", "", "signed witness reply")
		fs.StringVar(&ownerFile, "owner-file", "", "local original")
		fs.StringVar(&witnessFile, "witness-file", "", "received witness output")
	default:
		return nil, errors.New(usage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 || *request == "" || speculum.ValidateSHA256(*pin) != nil {
		return nil, errors.New("provide request path, pair fingerprint and named arguments")
	}
	var p testis.Pair
	if err := readRecord(*pairPath, &p, *pin); err != nil {
		return nil, err
	}
	src, err := speculum.HashFile(*source)
	if err != nil {
		return nil, err
	}
	rec, err := speculum.HashFile(*recipe)
	if err != nil {
		return nil, err
	}
	inputs := testis.Inputs{Source: src.SHA256, Recipe: rec.SHA256}
	var packet nex.SignedPacket
	if op == "request" {
		k, err := speculum.LoadPrivateKey(key)
		if err != nil {
			return nil, err
		}
		packet, err = testis.Issue(p, inputs, k.Identity, now)
		if err != nil {
			return nil, err
		}
		if err := writePacket(*request, packet); err != nil {
			return nil, err
		}
	} else if err := readRecord(*request, &packet, ""); err != nil {
		return nil, err
	}
	job, err := testis.Open(p, inputs, packet, now)
	if err != nil {
		return nil, err
	}
	data := map[string]any{"request_id": job.ID(), "inputs": inputs, "witness_id": p.Witness.ID(), "issued_at": packet.CreatedAtUTC}
	switch op {
	case "respond":
		k, err := speculum.LoadPrivateKey(key)
		if err != nil {
			return nil, err
		}
		response, err := job.Respond(role, k.Identity, artifact, now)
		if err != nil {
			return nil, err
		}
		if err := speculum.WriteAttestation(reply, response, false); err != nil {
			return nil, err
		}
		data["role"] = role
	case "verify":
		response, err := speculum.LoadAttestation(reply)
		if err != nil {
			return nil, err
		}
		d, err := job.Verify(role, &response, now)
		if err != nil {
			return nil, err
		}
		data["role"], data["sha256"], data["size"] = role, d.SHA256, d.Size
	case "compare":
		if ownerReply == "" || ownerFile == "" || witnessReply == "" || witnessFile == "" {
			return nil, errors.New("provide both reply paths and both artifact paths")
		}
		a, err := speculum.LoadAttestation(ownerReply)
		if err != nil {
			return nil, err
		}
		if _, err := os.Lstat(witnessReply); errors.Is(err, os.ErrNotExist) {
			return job.Compare(&a, nil, ownerFile, "", now)
		}
		b, err := speculum.LoadAttestation(witnessReply)
		if err != nil {
			return nil, err
		}
		return job.Compare(&a, &b, ownerFile, witnessFile, now)
	}
	return data, nil
}

func demo(now time.Time) (testis.Result, error) {
	var zero testis.Result
	dir, err := os.MkdirTemp("", "testis-")
	if err != nil {
		return zero, err
	}
	defer os.RemoveAll(dir)
	a, err := nex.NewIdentity()
	if err != nil {
		return zero, err
	}
	b, err := nex.NewIdentity()
	if err != nil {
		return zero, err
	}
	pa, err := a.Public()
	if err != nil {
		return zero, err
	}
	pb, err := b.Public()
	if err != nil {
		return zero, err
	}
	p := testis.Pair{Schema: "tessera/pair/v1", Owner: pa, Witness: pb}
	input := []byte("a shared local example")
	recipe := []byte("sha256/v1")
	in := testis.Inputs{Source: fmt.Sprintf("%x", sha256.Sum256(input)), Recipe: fmt.Sprintf("%x", sha256.Sum256(recipe))}
	pkt, err := testis.Issue(p, in, a, now)
	if err != nil {
		return zero, err
	}
	job, err := testis.Open(p, in, pkt, now)
	if err != nil {
		return zero, err
	}
	left, right := filepath.Join(dir, "left"), filepath.Join(dir, "right")
	for _, name := range []string{left, right} {
		result := sha256.Sum256(input)
		if err := os.WriteFile(name, result[:], 0600); err != nil {
			return zero, err
		}
	}
	ra, err := job.Respond(testis.Owner, a, left, now)
	if err != nil {
		return zero, err
	}
	rb, err := job.Respond(testis.Witness, b, right, now)
	if err != nil {
		return zero, err
	}
	return job.Compare(&ra, &rb, left, right, now)
}
