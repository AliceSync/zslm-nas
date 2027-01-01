package vault

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha512"
	"errors"
	"fmt"
	"github.com/AliceSync/zslm-nas/internal/model"
	"io"
	"os"
	"strings"
	"testing"
)

func codecTest(t *testing.T) {
	t.Helper()
	if bin := os.Getenv("ZSLM_TEST_BSDTAR"); bin != "" {
		old := archiveProgram
		archiveProgram = bin
		t.Cleanup(func() { archiveProgram = old })
	}
	if _, err := os.Stat(archiveProgram); err != nil {
		t.Skip("install Debian libarchive-tools for the codec tests")
	}
}
func refFor(t *testing.T, fs *FS, p string) FileRef {
	t.Helper()
	v, e := fs.Stat("admin", p)
	ok(t, e)
	return FileRef{p, v.ETag}
}
func TestWorkRoundTrip(t *testing.T) {
	codecTest(t)
	for _, format := range []string{"zip", "tar.gz", "7z"} {
		t.Run(format, func(t *testing.T) {
			ctx := t.Context()
			fs := setup(t)
			ok(t, fs.Mkdir("bob", "/one/测试"))
			ok(t, fs.Mkdir("bob", "/one/测试/子目录"))
			body := strings.Repeat("数据-测试\n", 1200)
			for _, p := range []string{"文件.txt", "子目录/二.txt"} {
				_, e := fs.Put(ctx, "bob", "/one/测试/"+p, strings.NewReader(body), WriteOptions{})
				ok(t, e)
			}
			q := Work{Action: "pack", Items: []FileRef{refFor(t, fs, "/one/测试")}, To: "/one/d." + format, Format: format}
			result, e := fs.Process(ctx, "bob", q, nil, nil)
			ok(t, e)
			if result.Output == nil || result.Bytes != int64(2*len(body)) {
				t.Fatal(result)
			}
			if _, e = fs.Process(ctx, "bob", q, nil, nil); !errors.Is(e, os.ErrExist) {
				t.Fatalf("overwrite %v", e)
			}
			q = Work{Action: "preview", Items: []FileRef{*result.Output}}
			result, e = fs.Process(ctx, "bob", q, nil, nil)
			ok(t, e)
			if len(result.Members) != 4 || result.Files != 2 || result.Dirs != 2 || result.Bytes != int64(2*len(body)) {
				t.Fatal(result)
			}
			q.Action = "extract"
			q.Selection = []string{"测试/子目录"}
			q.To = "/one/result"
			result, e = fs.Process(ctx, "bob", q, nil, nil)
			ok(t, e)
			if result.Files != 1 || result.Output == nil {
				t.Fatal(result)
			}
			if _, e = fs.Stat("bob", "/one/result/测试/文件.txt"); !errors.Is(e, os.ErrNotExist) {
				t.Fatal(e)
			}
			f, _, e := fs.Read("bob", "/one/result/测试/子目录/二.txt")
			ok(t, e)
			defer f.Close()
			v, e := io.ReadAll(f)
			ok(t, e)
			if string(v) != body {
				t.Fatal("wrong content")
			}
			q.To = "/one/missing"
			q.Selection = []string{"no-such-member"}
			if _, e = fs.Process(ctx, "bob", q, nil, nil); !errors.Is(e, errChoice) {
				t.Fatal(e)
			}
			if _, e = fs.Stat("bob", "/one/missing"); !errors.Is(e, os.ErrNotExist) {
				t.Fatal(e)
			}
			q.To = "/one/cancel"
			q.Selection = nil
			c, cancel := context.WithCancel(ctx)
			_, e = fs.Process(c, "bob", q, nil, func(v WorkProgress) {
				if v.Bytes > 0 {
					cancel()
				}
			})
			cancel()
			if !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
			if _, e = fs.Stat("bob", q.To); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("cancel published", e)
			}
		})
	}
}
func TestManifestBoundaries(t *testing.T) {
	for _, name := range []string{"../x", "/x", "a/../x", "a/b/../../x", "a//b", "C:/absolute", "x\\y", ".zslmnas-staging/tmp", "./../x", "./", "a/\u202ex", "a\x00"} {
		m := manifest{}
		if _, e := m.add(&tar.Header{Name: name, Typeflag: tar.TypeReg}, "/one/out"); e == nil {
			t.Fatal(name)
		}
	}
	for _, flag := range []byte{tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeGNUSparse} {
		m := manifest{}
		if _, e := m.add(&tar.Header{Name: "a", Typeflag: flag}, "/one/out"); e == nil {
			t.Fatal(flag)
		}
	}
	m := manifest{}
	_, e := m.add(&tar.Header{Name: "x/a", Typeflag: tar.TypeReg, Size: maxUnpacked}, "/one/out")
	ok(t, e)
	for _, name := range []string{"x/a", "x", "x/a/y", "b"} {
		if _, e = m.add(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: 1}, "/one/out"); e == nil {
			t.Fatal(name)
		}
	}
}
func TestArchiveUnsafeNotPublished(t *testing.T) {
	codecTest(t)
	for _, name := range []string{"../bad", "/bad", "same", "symlink"} {
		fs := setup(t)
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		w, e := z.Create("same")
		ok(t, e)
		_, e = w.Write([]byte("first"))
		ok(t, e)
		h := &zip.FileHeader{Name: name}
		if name == "symlink" {
			h.SetMode(os.ModeSymlink | 0777)
		}
		w, e = z.CreateHeader(h)
		ok(t, e)
		_, e = w.Write([]byte("bad"))
		ok(t, e)
		ok(t, z.Close())
		_, e = fs.Put(t.Context(), "bob", "/one/x.zip", &b, WriteOptions{})
		ok(t, e)
		q := Work{Action: "extract", Items: []FileRef{refFor(t, fs, "/one/x.zip")}, To: "/one/out"}
		if _, e = fs.Process(t.Context(), "bob", q, nil, nil); e == nil {
			t.Fatalf("accepted %q", name)
		}
		if _, e = fs.Stat("bob", "/one/out"); !errors.Is(e, os.ErrNotExist) {
			t.Fatalf("partial output, %s, %v", name, e)
		}
	}
}

func TestWorkRevocationAndDigests(t *testing.T) {
	fs := setup(t)
	ctx := t.Context()
	body := []byte("hello")
	_, e := fs.Put(ctx, "bob", "/one/f", bytes.NewReader(body), WriteOptions{})
	ok(t, e)
	q := Work{Action: "checksum", Items: []FileRef{refFor(t, fs, "/one/f")}, Format: "sha512", Expected: fmt.Sprintf("%x", sha512.Sum512(body))}
	r, e := fs.Process(ctx, "bob", q, nil, nil)
	ok(t, e)
	if len(r.Hashes) != 1 || r.Hashes[0].Match == nil || !*r.Hashes[0].Match {
		t.Fatal(r)
	}
	q.Expected = strings.Repeat("0", 128)
	r, e = fs.Process(ctx, "bob", q, nil, nil)
	ok(t, e)
	if *r.Hashes[0].Match {
		t.Fatal("mismatch")
	}
	size := Work{Action: "size", Items: []FileRef{refFor(t, fs, "/one")}}
	r, e = fs.Process(ctx, "bob", size, nil, nil)
	ok(t, e)
	if r.Files != 1 || r.Bytes != 5 {
		t.Fatal(r)
	}
	_, e = fs.Process(ctx, "bob", q, nil, func(p WorkProgress) {
		if p.Bytes != 0 {
			ok(t, fs.store.Update(func(s *model.State) error { s.Rules = nil; return nil }))
		}
	})
	if e == nil {
		t.Fatal("revocation ignored")
	}
}
