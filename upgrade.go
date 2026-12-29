package main

import (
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

// fetchRelease downloads the latest binary and verifies its checksum. The result is
// nil if that version is already installed.
func fetchRelease(ctx context.Context, repo, current string) ([]byte, error) {
	b, err := download(ctx, githubAPI+"/repos/"+repo+"/releases/latest")
	if err != nil {
		return nil, err
	}
	var rel release
	if err := json.Unmarshal(b, &rel); err != nil {
		return nil, err
	}
	if strings.TrimPrefix(rel.Tag, "v") == current {
		return nil, nil
	}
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

// upgrade fetches the latest version or uses a local file.
func upgrade(repo string, args []string, out io.Writer) error {
	var b []byte
	var err error
	switch {
	case len(args) == 1:
		b, err = os.ReadFile(args[0])
	case len(args) > 1:
		err = errors.New("usage: adguard upgrade [<file>]")
	case repo == "":
		err = errors.New("no update source configured.\n" +
			"  GitHub:     adguard config set upgrade_repo=<owner>/<repo>\n" +
			"  local file: adguard upgrade <file>")
	default:
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		b, err = fetchRelease(ctx, repo, version)
		if err == nil && b == nil {
			fmt.Fprintln(out, "Already up to date:", version)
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
