package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/gnapp"
	v2 "github.com/AliceSync/zslm-nas/gnapp/v2"
)

func decodeManifest(data []byte) (v2.Manifest, error) {
	var m v2.Manifest
	// Refuse duplicate keys, including case aliases in nested objects.
	d := json.NewDecoder(bytes.NewReader(data))
	var value func() error
	value = func() error {
		a, e := d.Token()
		if e != nil {
			return e
		}
		if a != json.Delim('{') && a != json.Delim('[') {
			return nil
		}
		seen := map[string]bool{}
		for d.More() {
			if a == json.Delim('{') {
				k, e := d.Token()
				name, ok := k.(string)
				name = strings.ToLower(name)
				if e != nil || !ok || seen[name] {
					return v2.ErrPackage
				}
				seen[name] = true
			}
			if e := value(); e != nil {
				return e
			}
		}
		_, e = d.Token()
		return e
	}
	if !utf8.Valid(data) || value() != nil || d.Decode(new(any)) != io.EOF {
		return m, v2.ErrPackage
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || m.SHA256 != "" || m.Platform != "" || m.Key != "" || m.Bytes != 0 || m.Entry != "" {
		return m, v2.ErrPackage
	}
	return m, nil
}
func runV2(args []string) error {
	usage := errors.New("gnapp v2 keygen -out FILE | pack -manifest app.json -program FILE -key FILE -out FILE | inspect FILE | verify -fingerprint SHA256 -sha256 SHA256 FILE | catalog-check -public ED25519 catalog.json | catalog -serial N -key FILE -out catalog.json [-days N] [-notes ID/VERSION.gnapp=TEXT] [-revoked-keys SHA,...] [-revoked-packages SHA,...] [PACKAGE ...]")
	if len(args) < 2 {
		return usage
	}
	if args[0] == "keygen" {
		return run(args)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	manifest := fs.String("manifest", "", "开发清单")
	exe := fs.String("program", "", "静态可执行程序")
	key := fs.String("key", "", "私钥文件")
	out := fs.String("out", "", "新文件")
	pin := fs.String("fingerprint", "", "已核对的发行者公钥指纹")
	digest := fs.String("sha256", "", "完整应用包 SHA-256")
	public := fs.String("public", "", "已核对的目录公钥")
	notes := map[string]string{}
	fs.Func("notes", "更新说明 ID/VERSION.gnapp=TEXT，可多次使用", func(v string) error {
		k, n, ok := strings.Cut(v, "=")
		if !ok || n == "" || k == "" || notes[k] != "" || len(notes) >= 256 {
			return usage
		}
		notes[k] = n
		return nil
	})
	serial := fs.Uint64("serial", 0, "单调递增的目录序列号")
	days := fs.Int("days", 14, "有效天数")
	revokedKeys := fs.String("revoked-keys", "", "吊销的发行者指纹")
	revokedPackages := fs.String("revoked-packages", "", "吊销的应用包摘要")
	if e := fs.Parse(args[1:]); e != nil {
		return e
	}
	item := func(file string) (v2.Offer, error) {
		b, e := read(file, v2.MaxBundle, false)
		if e != nil {
			return v2.Offer{}, e
		}
		m, _, e := v2.Verify(b)
		if e != nil {
			return v2.Offer{}, e
		}
		return v2.Offer{Manifest: m, Digest: gnapp.Hash(b), Size: len(b)}, nil
	}
	if args[0] == "catalog-check" {
		if fs.NFlag() != 1 || *public == "" || fs.NArg() != 1 {
			return usage
		}
		data, e := read(fs.Arg(0), v2.MaxCatalog, false)
		if e != nil {
			return e
		}
		c, e := v2.VerifyCatalog(data, *public, time.Now())
		if e != nil {
			return e
		}
		fmt.Printf("目录 %d  有效期至 %s  %d 个版本\n", c.Serial, time.Unix(c.Expires, 0).UTC().Format(time.RFC3339), len(c.Items))
		for _, item := range c.Items {
			fmt.Printf("%s  %s\n", item.Digest, item.File())
		}
		return nil
	}
	if args[0] == "inspect" || args[0] == "verify" {
		verify := args[0] == "verify"
		if fs.NArg() != 1 || !verify && fs.NFlag() != 0 || verify && (fs.NFlag() != 2 || *pin == "" || *digest == "") {
			return usage
		}
		o, e := item(fs.Arg(0))
		if e != nil {
			return e
		}
		if verify && (strings.ToLower(*pin) != gnapp.Fingerprint(o.Manifest.Key) || strings.ToLower(*digest) != o.Digest) {
			return errors.New("发行者指纹或应用包摘要不符")
		}
		b, _ := json.MarshalIndent(o, "", "  ")
		fmt.Printf("%s\nEd25519 SHA-256 %s\n", b, gnapp.Fingerprint(o.Manifest.Key))
		return nil
	}
	if *public != "" || *pin != "" || *digest != "" || *key == "" || *out == "" || args[0] != "pack" && args[0] != "catalog" {
		return usage
	}
	seed, e := read(*key, ed25519.SeedSize, true)
	if e != nil {
		return e
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return v2.ErrPackage
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	var body []byte
	switch args[0] {
	case "pack":
		if fs.NFlag() != 4 || fs.NArg() != 0 || *manifest == "" || *exe == "" {
			return usage
		}
		data, e := read(*manifest, v2.MaxManifest, false)
		if e != nil {
			return e
		}
		m, e := decodeManifest(data)
		if e != nil {
			return e
		}
		program, e := read(*exe, v2.MaxProgram, false)
		if e != nil {
			return e
		}
		b, err := v2.Pack(m, program, private)
		if err != nil {
			return err
		}
		body = b
	case "catalog":
		if *serial < 1 || *days < 1 || *days > 90 || *manifest != "" || *exe != "" || fs.NArg() > 256 {
			return usage
		}
		now := time.Now().UTC()
		c := v2.Catalog{Serial: *serial, Issued: now.Unix(), Expires: now.AddDate(0, 0, *days).Unix()}
		if *revokedKeys != "" {
			c.RevokedKeys = strings.Split(*revokedKeys, ",")
		}
		if *revokedPackages != "" {
			c.RevokedPackages = strings.Split(*revokedPackages, ",")
		}
		for _, file := range fs.Args() {
			offer, err := item(file)
			if err != nil {
				return err
			}
			offer.Notes = notes[offer.File()]
			delete(notes, offer.File())
			c.Items = append(c.Items, offer)
			fmt.Printf("%s  %s\n", offer.Digest, offer.File())
		}
		if len(notes) != 0 {
			return errors.New("存在没有对应应用包的更新说明")
		}
		body, e = v2.SignCatalog(c, private, now)
		if e != nil {
			return e
		}
	default:
		return usage
	}
	if e = save(*out, body, 0644); e != nil {
		return e
	}
	fmt.Printf("%s  %s\n", gnapp.Hash(body), *out)
	return nil
}
