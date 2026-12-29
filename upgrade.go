package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A release contains the binary "adguardhome-cli-linux-<arch>" and the file "SHA256SUMS".
// The repository is set as upgrade_repo in the config and has to be public.

var githubAPI = "https://api.github.com"

const maxDownload = 64 << 20

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func download(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "adguard")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP status %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err == nil && len(b) > maxDownload {
		err = errors.New("download too large")
	}
	return b, err
}

func latestRelease(ctx context.Context, repo string) (*release, error) {
	b, err := download(ctx, githubAPI+"/repos/"+repo+"/releases/latest")
	if err != nil {
		return nil, err
	}
	var rel release
	if err := json.Unmarshal(b, &rel); err != nil {
		return nil, err
	}
	if parseVersion(rel.version()) == nil {
		return nil, fmt.Errorf("unexpected release tag %q", rel.Tag)
	}
	return &rel, nil
}

func (r *release) version() string { return strings.TrimPrefix(r.Tag, "v") }

// parseVersion reads "1.2.3". The result is nil for anything else, such as "dev",
// which makes it older than every release.
func parseVersion(s string) []int {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil
	}
	var v []int
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 31)
		if err != nil {
			return nil
		}
		v = append(v, int(n))
	}
	return v
}

// fetch downloads the binary and verifies its checksum.
func (rel *release) fetch(ctx context.Context) ([]byte, error) {
	var err error
	name := "adguardhome-cli-linux-" + runtime.GOARCH
	files := map[string][]byte{}
	for _, a := range rel.Assets {
		if a.Name == name || a.Name == "SHA256SUMS" {
			if files[a.Name], err = download(ctx, a.URL); err != nil {
				return nil, err
			}
		}
	}
	if files[name] == nil || files["SHA256SUMS"] == nil {
		return nil, fmt.Errorf("release %s does not contain %s or SHA256SUMS", rel.Tag, name)
	}
	sum := sha256.Sum256(files[name])
	for line := range strings.Lines(string(files["SHA256SUMS"])) {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name && f[0] == hex.EncodeToString(sum[:]) {
			return files[name], nil
		}
	}
	return nil, fmt.Errorf("checksum mismatch for %s", name)
}

// confirm asks on the terminal. Without a terminal it fails instead of waiting.
func confirm(question string, out io.Writer) (bool, error) {
	errNoAnswer := errors.New("no terminal to ask for confirmation, use: adguard upgrade -y")
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false, errNoAnswer
	}
	fmt.Fprint(out, question, " [y/N] ")
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && answer == "" {
		fmt.Fprintln(out)
		return false, errNoAnswer
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes", nil
}

// checkRelease returns the binary of the latest release if it is newer than current
// and ask agrees. Otherwise the result is nil.
func checkRelease(repo, current string, ask func(string, io.Writer) (bool, error), out io.Writer) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rel, err := latestRelease(ctx, repo)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "Installed: %s\nLatest:    %s\n", current, rel.version())
	if slices.Compare(parseVersion(rel.version()), parseVersion(current)) <= 0 {
		fmt.Fprintln(out, "Already up to date.")
		return nil, nil
	}
	fmt.Fprintf(out, "Changes:   https://github.com/%s/releases/tag/%s\n", repo, rel.Tag)
	if ok, err := ask("Upgrade now? DNS is interrupted for a few seconds.", out); err != nil || !ok {
		if err == nil {
			fmt.Fprintln(out, "Nothing changed.")
		}
		return nil, err
	}
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return rel.fetch(ctx)
}

// upgrade installs the latest release after asking, or a local file. With yes it
// does not ask.
func upgrade(repo string, args []string, yes bool, out io.Writer) error {
	var b []byte
	var err error
	switch {
	case len(args) == 1:
		b, err = os.ReadFile(args[0])
	case len(args) > 1:
		err = errors.New("usage: adguard upgrade [-y] [<file>]")
	case repo == "":
		err = errors.New("no update source configured.\n" +
			"  GitHub:     adguard config set upgrade_repo=<owner>/<repo>\n" +
			"  local file: adguard upgrade <file>")
	default:
		ask := confirm
		if yes {
			ask = func(string, io.Writer) (bool, error) { return true, nil }
		}
		if b, err = checkRelease(repo, version, ask, out); err == nil && b == nil {
			return nil
		}
	}
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	v, err := replaceBinary(exe, b)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Installed: %s", v)
	if active(service) {
		return systemctl("restart", service)
	}
	return nil
}

// replaceBinary replaces exe. The old version is kept as .old.
func replaceBinary(exe string, b []byte) (version string, err error) {
	tmp := exe + ".new"
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return "", err
	}
	v, err := exec.Command(tmp, "version").Output()
	if err != nil || !strings.HasPrefix(string(v), "adguard version ") {
		return "", errors.New("the file is not a working adguard binary")
	}
	os.Remove(exe + ".old")
	if err := os.Link(exe, exe+".old"); err != nil {
		return "", err
	}
	return string(v), os.Rename(tmp, exe)
}
