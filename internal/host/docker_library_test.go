package host

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/docker"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

func TestDockerLibraryPreparing(t *testing.T) {
	m := new(Machine)
	m.dockerMu.Lock()
	defer m.dockerMu.Unlock()
	out, err := m.manageDocker(t.Context(), Request{})
	want := &docker.Status{Storage: &docker.Storage{Busy: true}}
	if err != nil || !reflect.DeepEqual(out.Docker, want) {
		t.Fatalf("expected only a transition, got %+v %v", out.Docker, err)
	}
	for _, r := range []Request{
		{Owner: "owner", Action: "start", Docker: &docker.Request{}},
		{Owner: "owner", Action: "library-off"},
	} {
		if _, err := m.manageDocker(t.Context(), r); !errors.Is(err, errDockerBusy) {
			t.Fatalf("%s: expected a busy response, got %v", r.Action, err)
		}
	}
}

func libraryPoint(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0711); e != nil {
		t.Fatal(e)
	}
	return root
}

func poolForLibrary(name string) shop.Location {
	return shop.Location{Pool: name, Registration: secure.Random(32)}
}

func TestLibraryBoundToOriginalTree(t *testing.T) {
	point := libraryPoint(t)
	loc := poolForLibrary("lake")
	for _, bad := range []shop.Location{{}, {Pool: "lake"}, {Pool: "local", Registration: loc.Registration}} {
		if _, e := newLibrary(point, bad, "overlay2"); e == nil {
			t.Fatal("accepted missing registration")
		}
	}
	if _, e := newLibrary(point, loc, "other"); e == nil {
		t.Fatal("unrecognized storage driver")
	}
	l, e := newLibrary(point, loc, "overlay2")
	if e != nil {
		t.Fatal(e)
	}
	path, e := l.verify(point)
	if e != nil || path != filepath.Join(point, "system", "docker", l.Key) {
		t.Fatal(path, e)
	}
	if !strings.Contains(l.environment(), "--storage-driver=overlay2\n") {
		t.Fatal("missing driver")
	}
	other := libraryPoint(t)
	for _, p := range dockerParts {
		dest := filepath.Join(path, p.name)
		if e := os.Rename(dest, dest+"-original"); e != nil {
			t.Fatal(e)
		}
		if e := os.Symlink(other, dest); e != nil {
			t.Fatal(e)
		}
		if _, e := l.verify(point); e == nil {
			t.Fatal("accepted link", p.name)
		}
		if e := os.Remove(dest); e != nil {
			t.Fatal(e)
		}
		if e := os.Mkdir(dest, p.mode); e != nil {
			t.Fatal(e)
		}
		if _, e := l.verify(point); e == nil {
			t.Fatal("accepted replaced tree", p.name)
		}
		if e := l.releaseFiles(point); e == nil {
			t.Fatal("deleted unverified tree")
		}
		if e := os.Remove(dest); e != nil {
			t.Fatal(e)
		}
		if e := os.Rename(dest+"-original", dest); e != nil {
			t.Fatal(e)
		}
	}
	if e := l.releaseFiles(point); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("retained empty library")
	}
}

func TestLibraryReleaseInterruption(t *testing.T) {
	point := libraryPoint(t)
	l, e := newLibrary(point, poolForLibrary("blue"), "vfs")
	if e != nil {
		t.Fatal(e)
	}
	path, e := l.verify(point)
	if e != nil {
		t.Fatal(e)
	}
	retired := filepath.Join(filepath.Dir(path), ".release-"+l.Key)
	if e := os.Mkdir(retired, 0700); e != nil {
		t.Fatal(e)
	}
	if l.releaseFiles(point) == nil {
		t.Fatal("replaced conflicting directory")
	}
	if e := os.Remove(retired); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(path, retired); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(retired, "containerd")); e != nil {
		t.Fatal(e)
	}
	changed := l
	changed.Root++
	if changed.releaseFiles(point) == nil {
		t.Fatal("accepted another release directory")
	}
	for range 2 {
		if e := l.releaseFiles(point); e != nil {
			t.Fatal("release retry", e)
		}
	}
}

func TestLibrariesRejectDuplicatesAndProtectParkedData(t *testing.T) {
	m := &Machine{db: libraryPoint(t)}
	first, e := newLibrary(libraryPoint(t), poolForLibrary("lake"), "overlay2")
	if e != nil {
		t.Fatal(e)
	}
	second, e := newLibrary(libraryPoint(t), poolForLibrary("stone"), "vfs")
	if e != nil {
		t.Fatal(e)
	}
	s := librarySet{Libraries: []dockerLibrary{first, second}, Active: first.Key}
	if err := m.saveLibraries(s); err != nil {
		t.Fatal(err)
	}
	if got, err := m.libraries(); err != nil || !reflect.DeepEqual(got, s) {
		t.Fatal("round trip", err)
	}
	if m.libraryDependency("lake", false) == nil || m.libraryDependency("stone", false) != nil || m.libraryDependency("stone", true) == nil {
		t.Fatal("incorrect library dependency")
	}
	s.Removing = first.Key
	if m.saveLibraries(s) == nil {
		t.Fatal("cannot use active and pending together")
	}
	s.Active = ""
	if m.saveLibraries(s) != nil || !m.libraryView(s, nil).Removing {
		t.Fatal("missing pending state")
	}
	for _, v := range []dockerLibrary{first, second} {
		s.Libraries[1] = v
		if v.Key == first.Key {
			s.Libraries[1].Key = secure.Random(32)
		} else {
			s.Libraries[1].Key = first.Key
		}
		if m.saveLibraries(s) == nil {
			t.Fatal("duplicate key or pool accepted")
		}
	}
}

func TestReportParentAndBrokerOwner(t *testing.T) {
	root := libraryPoint(t)
	loc := poolForLibrary("stone")
	makeDir := func() (uint64, error) {
		r, e := makeReportStorage(root, loc, os.Getuid(), os.Getgid())
		return r.Inode, e
	}
	id, e := makeDir()
	if e != nil || id == 0 {
		t.Fatal(e)
	}
	if again, e := makeDir(); e != nil || id != again {
		t.Fatal("unstable data directory")
	}
	path := filepath.Join(root, "system", "tools")
	if e := os.Chmod(path, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := makeDir(); e == nil {
		t.Fatal("accepted readable reports directory")
	}
	if e := os.Rename(path, path+"-old"); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(path+"-old", path); e != nil {
		t.Fatal(e)
	}
	if _, e := makeDir(); e == nil {
		t.Fatal("accepted substituted report path")
	}
}
