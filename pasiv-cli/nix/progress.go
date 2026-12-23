package pasivnix

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
)

// Status and terminal errors travel in-band. A half-closed transport may
// remain open for minutes, so neither peer relies on EOF for job completion.
type frame struct {
	ExpectedBuilds int               `json:",omitempty"`
	Sources        map[string]string `json:",omitempty"`
	Activity       json.RawMessage   `json:",omitempty"`
	Build          string            `json:",omitempty"`
	Finished       string            `json:",omitempty"`
	Failed         bool              `json:",omitempty"`
	Built          bool              `json:",omitempty"`
	Status         string            `json:",omitempty"`
	Error          string            `json:",omitempty"`
	Missing        []string          `json:",omitempty"`
	Result         *Response         `json:",omitempty"`
}

func send(out io.Writer, f frame) { check(json.NewEncoder(out).Encode(f)) }
func reportFailure(out io.Writer) {
	if e := recover(); e != nil {
		_ = json.NewEncoder(out).Encode(frame{Error: fmt.Sprint(e)})
		panic(e)
	}
}
func status(out io.Writer, text string) {
	if out != nil && text != "" {
		send(out, frame{Status: text})
	}
}
func receive(r *bufio.Reader, log func(string)) frame {
	for {
		var f frame
		message(r, &f)
		if f.Error != "" {
			panic(fmt.Errorf("%s", f.Error))
		}
		if f.ExpectedBuilds > 0 || f.Activity != nil || f.Build != "" || f.Built || f.Failed {
			send(os.Stdout, f)
			continue
		}
		if f.Status == "" {
			return f
		}
		log(f.Status)
	}
}
func printStatus(line string) {
	if len(os.Args) > 1 && (os.Args[1] == "realise" || os.Args[1] == "refresh") {
		status(os.Stdout, line)
	} else {
		fmt.Fprintln(os.Stderr, line)
	}
}

// Strip the entire ANSI sequence before removing individual control characters.
// Nix includes color codes even in internal-json diagnostic strings.
var ansiCSI = regexp.MustCompile("(?:\x1b\\[|\u009b)[0-?]*[ -/]*[@-~]")

// Worker stderr is untrusted. Never interpret it as protocol or terminal control.
func cleanLog(b []byte) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, ansiCSI.ReplaceAllString(string(b), ""))
}
