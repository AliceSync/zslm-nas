package addon

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

func TestCatalogIsClosed(t *testing.T) {
	for _, version := range []string{"", "latest", "v2.2.0-rc.1", "../2.2.0", "https://example.invalid"} {
		if _, e := Download(context.Background(), netcfg.Profile{}, version, nil); e != ErrVersion {
			t.Fatal(version, e)
		}
	}
	for _, x := range []string{"http://release-assets.githubusercontent.com/a", "https://user@objects.githubusercontent.com/a", "https://release-assets.githubusercontent.com.evil.example/a", "https://127.0.0.1/a", "https://github.com/other", "https://release-assets.githubusercontent.com:8443/"} {
		u, _ := url.Parse(x)
		if redirect(&http.Request{URL: u}, nil) == nil {
			t.Fatal("accepted", x)
		}
	}
	r, _ := http.NewRequest("GET", "https://release-assets.githubusercontent.com/expected", nil)
	r.Header.Set("Referer", "not-sent")
	if redirect(r, nil) != nil || r.Referer() != "" || redirect(r, make([]*http.Request, 5)) == nil {
		t.Fatal("asset redirection")
	}
}
func TestTarOnlyReadsPinnedRegularEntry(t *testing.T) {
	v := Release{Version: "1.0.0", BinaryBytes: 4, BinarySHA256: digest([]byte("good"))}
	for _, kind := range []string{"valid", "wrong-content", "duplicate", "link", "missing", "outside", "digest"} {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		w := tar.NewWriter(gz)
		name := v.base() + "/bin/autotask"
		write := func(h tar.Header, data string) {
			t.Helper()
			h.Size = int64(len(data))
			if e := w.WriteHeader(&h); e != nil {
				t.Fatal(e)
			}
			if data != "" {
				if _, e := w.Write([]byte(data)); e != nil {
					t.Fatal(e)
				}
			}
		}
		write(tar.Header{Name: v.base() + "/bin/autotask-utls"}, "never")
		if kind != "missing" {
			data := "good"
			if kind == "wrong-content" {
				data = "fake"
			}
			write(tar.Header{Name: name}, data)
		}
		switch kind {
		case "link":
			write(tar.Header{Name: v.base() + "/x", Typeflag: tar.TypeSymlink, Linkname: name}, "")
		case "duplicate":
			write(tar.Header{Name: name}, "good")
		case "outside":
			write(tar.Header{Name: v.base() + "/../bad"}, "file")
		}
		if w.Close() != nil || gz.Close() != nil {
			t.Fatal("archive")
		}
		v.SHA256 = digest(b.Bytes())
		v.Bytes = int64(b.Len())
		if kind == "digest" {
			v.SHA256 = strings.Repeat("0", 64)
		}
		got, err := unpack(v, b.Bytes())
		if kind == "valid" {
			if err != nil || string(got) != "good" {
				t.Fatal(kind, err)
			}
		} else if err == nil || got != nil {
			t.Fatal("accepted", kind)
		}
	}
}
func TestReviewedRelease(t *testing.T) {
	file := os.Getenv("ZSLMNAS_AUTOTASK_ARCHIVE")
	if file == "" {
		t.Skip("optional official offline AutoTask archive")
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v := Releases()[0]
	var seen int64
	bin, err := DecodeArchive(v.Version, f, func(n int64) { seen = n })
	if err != nil || seen != v.Bytes {
		t.Fatal("read", err, seen)
	}
	if result, e := Identify(bin); e != nil || result != v {
		t.Fatal(e)
	}
	bin[100] ^= 1
	if _, e := Identify(bin); e == nil {
		t.Fatal("accepted damaged program")
	}
}
