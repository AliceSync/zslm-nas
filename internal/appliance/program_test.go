package appliance

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/version"
)

func TestSignedProgramChain(t *testing.T) {
	for _, exe := range []string{"/usr/bin/ssh-keygen", "/usr/bin/dpkg-deb"} {
		if _, e := os.Stat(exe); os.IsNotExist(e) {
			t.Skip("needs Debian release tools")
		}
	}
	root := t.TempDir()
	m := New()
	m.root = root
	m.Dir = root
	run := func(exe string, args ...string) {
		t.Helper()
		c := exec.Command(exe, args...)
		c.Dir = root
		c.Env = []string{"LANG=C", "PATH=/usr/bin:/bin", "HOME=" + root}
		if b, e := c.CombinedOutput(); e != nil {
			t.Fatal(exe, e, string(b))
		}
	}
	read := func(name string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(root, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	// Both keys and the inert package live in a private test directory.
	run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "local-sign")
	signer := read("local-sign.pub")
	_, pin, e := releaseKey(signer)
	must(e)
	if !strings.HasPrefix(pin, "SHA256:") {
		t.Fatal(pin)
	}
	for _, v := range [][]byte{append(signer, signer...), read("local-sign"), []byte("ssh-ed25519 AAAA")} {
		if _, _, e := releaseKey(v); e == nil {
			t.Fatal("unexpected signer")
		}
	}
	must(os.MkdirAll(filepath.Dir(m.path(programKey)), 0700))
	must(os.WriteFile(m.path(programKey), signer, 0600))
	must(os.MkdirAll(filepath.Join(root, "src", "DEBIAN"), 0755))
	const name = "zslm-nas-0.9.0-install-amd64.tar.gz"
	stamp := "1798761600.local." + strings.Repeat("d", 64)
	control := "Package: zslm-nas\nVersion: 0.9.0\nArchitecture: amd64\nMaintainer: Lab <lab@example.invalid>\nDescription: unsigned empty lab fixture\nX-ZSLM-Build: " + stamp + "\n"
	must(os.WriteFile(filepath.Join(root, "src", "DEBIAN", "control"), []byte(control), 0644))
	run("/usr/bin/dpkg-deb", "--root-owner-group", "--build", "src", "pkg.deb")
	kit := new(bytes.Buffer)
	gzipper := gzip.NewWriter(kit)
	ar := tar.NewWriter(gzipper)
	deb := read("pkg.deb")
	must(ar.WriteHeader(&tar.Header{Name: "zslm-nas-0.9.0-install-amd64/zslm-nas_0.9.0_amd64.deb", Mode: 0644, Size: int64(len(deb))}))
	_, e = ar.Write(deb)
	must(e)
	must(ar.Close())
	must(gzipper.Close())
	digest := fmt.Sprintf("%x  %s\n", sha256.Sum256(kit.Bytes()), name)
	must(os.WriteFile(m.file("SHA256SUMS"), []byte(digest), 0600))
	run("/usr/bin/ssh-keygen", "-Y", "sign", "-f", "local-sign", "-n", programNamespace, "SHA256SUMS")
	sig := read("SHA256SUMS.sig")
	upload := func(archive []byte, hash string, signature []byte) (string, error) {
		t.Helper()
		buf := new(bytes.Buffer)
		form := multipart.NewWriter(buf)
		for _, field := range []struct {
			k, n string
			b    []byte
		}{{"kit", name, archive}, {"SHA256SUMS", "SHA256SUMS", []byte(hash)}, {"SHA256SUMS.sig", "SHA256SUMS.sig", signature}} {
			f, e := form.CreateFormFile(field.k, field.n)
			must(e)
			_, e = f.Write(field.b)
			must(e)
		}
		must(form.Close())
		dir := t.TempDir()
		filename, e := receiveProgram(t.Context(), dir, form.FormDataContentType(), buf)
		must(e)
		got, e := m.authenticateProgram(t.Context(), dir, filename)
		if e == nil && (got.Version != "0.9.0" || got.Build != "20270101.000000-dddddddddddd" || got.Signer != pin || got.DebSHA256 != fmt.Sprintf("%x", sha256.Sum256(deb))) {
			t.Fatal(got)
		}
		return dir, e
	}
	_, e = upload(kit.Bytes(), digest, sig)
	must(e)
	for _, v := range []struct {
		file      []byte
		sums      string
		signature []byte
	}{
		{[]byte("changed"), digest, sig}, {kit.Bytes(), digest + "\n", sig}, {kit.Bytes(), digest, []byte("invalid")},
	} {
		dir, e := upload(v.file, v.sums, v.signature)
		if e == nil {
			t.Fatal("accepted unverified input")
		}
		if _, e := os.Stat(filepath.Join(dir, "candidate.deb")); !os.IsNotExist(e) {
			t.Fatal("unpacked before authentication")
		}
	}
	if _, e = manifestHash([]byte(digest+digest), name); e == nil {
		t.Fatal("duplicated digest")
	}
	must(os.Chmod(m.path(programKey), 0666))
	if _, _, e = m.signer(); !errors.Is(e, errSigner) {
		t.Fatal("writable signer accepted")
	}
	must(os.Chmod(m.path(programKey), 0600))
	lock, e := m.exclusive()
	must(e)
	if e = m.revokeRelease(); e == nil {
		t.Fatal("release revoked during running maintenance")
	}
	must(lock.Close())
	if _, _, e = m.signer(); e != nil {
		t.Fatal(e)
	}
	must(m.revokeRelease())
	must(m.revokeRelease())
	if _, _, e = m.signer(); !errors.Is(e, errSigner) {
		t.Fatal("revoked signer accepted")
	}
}

func TestProgramPreviewScopeAndExpiry(t *testing.T) {
	j := programJob{Boot: bootID(), Base: version.Current().ID, Owner: secure.Digest("local")}
	j.ID = secure.Random(16)
	j.Status = "prepared"
	j.Expires = time.Now().Add(time.Minute)
	if !j.valid("local", j.ID) || j.valid("foreign", j.ID) || j.valid("local", secure.Random(16)) {
		t.Fatal("wrong scope")
	}
	j.Status = "queued"
	if j.valid("local", j.ID) {
		t.Fatal("preview replayed")
	}
	j.Status = "prepared"
	j.Expires = time.Now().Add(-time.Second)
	if j.valid("local", j.ID) {
		t.Fatal("expired preview")
	}
	m := New()
	m.run = func(context.Context, time.Duration, io.Reader, string, ...string) (string, error) {
		return "", os.ErrInvalid
	}
	for _, v := range []string{version.Number, "0.8.9"} {
		if e := m.programOrder(t.Context(), ProgramPreview{Version: v, Source: version.Current().Source}); !errors.Is(e, errOrder) {
			t.Fatal(e)
		}
	}
	if _, e := version.Parse("1798761600.local." + strings.Repeat("g", 64)); e {
		t.Fatal("bad build source")
	}
}
