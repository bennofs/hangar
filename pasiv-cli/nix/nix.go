package pasivnix

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

func run(data []byte, args ...string) string {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stderr = os.Stderr
	return strings.TrimSpace(string(must(cmd.Output())))
}

var storePattern = regexp.MustCompile("^/nix/store/[" + alphabet + "]{32}-([A-Za-z0-9+._?=-]{1,211})$")

func pathName(p string) string {
	m := storePattern.FindStringSubmatch(p)
	require(m != nil, fmt.Sprintf("invalid store path %q", p))
	return m[1]
}

func sourcePath(kind, name string, digest []byte, refs []string) string {
	for _, r := range refs {
		kind += ":" + r
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:sha256:%x:/nix/store:%s", kind, digest, name)))
	var compressed [21]byte
	for i, v := range sum {
		compressed[i%20] ^= v
	}
	var out strings.Builder
	for i := 155; i >= 0; i -= 5 {
		out.WriteByte(alphabet[(le.Uint16(compressed[i/8:])>>(i%8))&31])
	}
	return prefix + out.String() + "-" + name
}

type Input struct {
	Outputs        []string
	DynamicOutputs map[string]json.RawMessage
}
type Output struct{ Path, Hash, Method string }
type Plan struct {
	Inputs struct {
		Drvs map[string]Input
		Srcs []string
	}
	Outputs         map[string]Output
	Env             map[string]string
	StructuredAttrs map[string]json.RawMessage
}

func show(root string, paths ...string) map[string]json.RawMessage {
	var result struct {
		Version     int
		Derivations map[string]json.RawMessage
	}
	check(json.Unmarshal([]byte(run(nil, append([]string{"nix", "derivation", "show", "--store", root}, paths...)...)), &result))
	require(result.Version == 4, "Nix derivation JSON v4 required")
	return result.Derivations
}
func register(root string, db []byte) {
	if len(db) > 0 {
		run(db, "nix-store", "--store", root, "--load-db")
	}
}

type drvImporter struct {
	s      *Store
	cmd    *exec.Cmd
	input  io.WriteCloser
	pipe   io.ReadCloser
	output *bufio.Reader
	arena  narArena
}

func (d *drvImporter) close() {
	if d.cmd != nil {
		cmd := d.cmd
		d.cmd = nil
		d.input.Close()
		d.pipe.Close()
		check(cmd.Wait())
	}
}

func (d *drvImporter) add(p string, raw json.RawMessage) *Object {
	s := d.s
	root := s.State + "/nix"
	if d.cmd == nil {
		cmd := exec.Command(s.adapter, "--import-drvs", root)
		cmd.Stderr = os.Stderr
		d.input = must(cmd.StdinPipe())
		d.pipe = must(cmd.StdoutPipe())
		d.output = bufio.NewReader(d.pipe)
		check(cmd.Start())
		d.cmd = cmd
		d.arena.s = s
	}
	check(json.NewEncoder(d.input).Encode(struct {
		Path string
		Drv  json.RawMessage
	}{p, raw}))
	var plan Plan
	message(d.output, &plan)
	// Only copy the canonical file produced by libnix. Pack small derivations
	// together instead of journalling an allocation and staging each in /tmp.
	data := must(os.ReadFile(root + p))
	n := int64(len(data))
	require(n > 0, "empty derivation")
	pos := d.arena.allocate(n)
	put(s.f, pos, data)
	if pad := align(n) - n; pad > 0 {
		put(s.f, pos+n, make([]byte, pad))
	}
	obj := inspect(s.f, &Node{Kind: 'f', Offset: pos, Size: n}, nil)
	obj.Plan = &plan
	for key, input := range plan.Inputs.Drvs {
		dep := s.Objects[prefix+key]
		require(dep != nil && len(input.DynamicOutputs) == 0, "missing or dynamic derivation")
		for _, name := range input.Outputs {
			_, ok := s.plan(prefix + key).Outputs[name]
			require(ok, "missing input output")
		}
		obj.Refs = append(obj.Refs, prefix+key)
	}
	for _, key := range plan.Inputs.Srcs {
		require(s.Objects[prefix+key] != nil, "missing source")
		obj.Refs = append(obj.Refs, prefix+key)
	}
	require(len(plan.Outputs) > 0, "no outputs")
	seen := map[string]bool{}
	for name, o := range plan.Outputs {
		if o.Hash != "" {
			supportedHash := strings.HasPrefix(o.Hash, "sha256-") || strings.HasPrefix(o.Hash, "sha512-")
			require(name == "out" && len(plan.Outputs) == 1 && supportedHash &&
				(o.Method == "flat" || o.Method == "nar"), "unsupported output addressing: "+p)
		}
		o.Path = prefix + o.Path
		pathName(o.Path)
		require(!strings.HasSuffix(o.Path, ".drv") && !seen[o.Path], "invalid output")
		seen[o.Path] = true
		plan.Outputs[name] = o
	}
	return obj
}

// Nix's derivation JSON omits the path of a fixed output, which follows from
// its name and hash.
func fixedPath(name string, o Output) string {
	algo, encoded, _ := strings.Cut(o.Hash, "-")
	digest := must(base64.StdEncoding.Strict().DecodeString(encoded))
	if algo == "sha256" && o.Method == "nar" {
		return sourcePath("source", name, digest, nil)
	}
	method := ""
	if o.Method == "nar" {
		method = "r:"
	}
	inner := sha256.Sum256([]byte(fmt.Sprintf("fixed:out:%s%s:%x:", method, algo, digest)))
	return sourcePath("output:out", name, inner[:], nil)
}

func (s *Store) addSource(p string, u Upload, r io.Reader) *Object {
	refs, length := u.Refs, u.Length
	require(!(u.Text && u.Flat) && (u.Text || u.Infer || len(refs) == 0), "invalid source method or references")
	require(!strings.HasSuffix(p, ".drv"), "expected source")
	sort.Strings(refs)
	for i, ref := range refs {
		require(s.Objects[ref] != nil && (i == 0 || refs[i-1] != ref), "invalid source reference")
	}
	pos := s.reserve(length)
	must(io.CopyN(io.NewOffsetWriter(s.f, pos), r, length))
	defer s.poolSlots.acquire()()
	tree := unpack(s.f, pos, length, 1)[0]
	obj := inspect(s.f, tree, nil)
	kind, digest := "source", must(hex.DecodeString(obj.Hash))
	// nix-store --import drops content-address metadata. Derive the
	// method by validating the complete identity, never from a client hash.
	if u.Infer {
		require(!u.Text && !u.Flat, "ambiguous source method")
		if len(refs) != 0 || sourcePath(kind, pathName(p), digest, nil) != p {
			u.Text = sourcePath("text", pathName(p), flat(s.f, tree, sha256.New()), refs) == p
			u.Flat = !u.Text
			require(!u.Flat || len(refs) == 0, "invalid imported references")
		}
	}
	if u.Text {
		kind = "text"
		digest = flat(s.f, tree, sha256.New())
	} else if u.Flat {
		// Flat fixed inputs (e.g. nix-channel archives) use Nix's output:out
		// fingerprint over the file digest. Never trust a client-supplied hash.
		inner := sha256.Sum256([]byte(fmt.Sprintf("fixed:out:sha256:%x:", flat(s.f, tree, sha256.New()))))
		kind, digest = "output:out", inner[:]
	}
	require(sourcePath(kind, pathName(p), digest, refs) == p, "source identity mismatch: "+p)
	if u.Flat {
		kind = "flat"
	}
	obj.Refs = refs
	obj.Source = kind
	return obj
}

func (s *Store) registerSources(paths []string) {
	if len(paths) == 0 {
		return
	}
	// Channel manifests are text inputs referencing a realised output.
	// The validation store normally only sees sources and derivations, so
	// register the catalog's reference closure in the same DB transaction.
	registrations := map[string]*Object{}
	for ref := range s.closure(paths) {
		registrations[ref] = s.Objects[ref]
	}
	register(s.State+"/nix", registration(registrations))
}

func checkFixed(f io.ReaderAt, obj *Object, o Output) {
	if o.Hash == "" {
		return
	}
	algo, expected, _ := strings.Cut(o.Hash, "-")
	newHash := sha256.New
	if algo == "sha512" {
		newHash = sha512.New
	} else {
		require(algo == "sha256", "unsupported fixed-output hash")
	}
	var digest []byte
	switch o.Method {
	case "flat":
		digest = flat(f, obj.Tree, newHash())
	case "nar":
		// The store always records SHA-256 NAR hashes. Only a derivation
		// requesting another digest requires a second canonical NAR stream.
		if algo == "sha256" {
			digest = must(hex.DecodeString(obj.Hash))
		} else {
			hash := newHash()
			s := scanner{out: hash}
			s.word("nix-archive-1")
			s.node(f, obj.Tree)
			digest = hash.Sum(nil)
		}
	default:
		panic("unsupported fixed-output method")
	}
	require(base64.StdEncoding.EncodeToString(digest) == expected && len(obj.Refs) == 0, "fixed-output mismatch")
}
