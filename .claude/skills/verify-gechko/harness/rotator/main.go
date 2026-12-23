// Command rotator runs the rotation steps of the Rotate keys guide on a key directory:
// load the keyring (or create it), rotate when asked, save it, then publish the current value.
//
//	rotator -keys KEY_DIR -run RUN_DIR -label LABEL [-rotate]
//
// It writes the published value as RUN_DIR/LABEL.b64 and RUN_DIR/current.b64,
// and the value of the next key, not yet published, as RUN_DIR/upcoming.b64.
// It prints one JSON object.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/go-ech/gechko"
)

const publicName = "public.example.test"

func main() {
	keys := flag.String("keys", "", "key directory (gechko.Dir)")
	run := flag.String("run", "", "run directory, where published values go")
	label := flag.String("label", "", "name of the published value")
	rotate := flag.Bool("rotate", false, "rotate before saving, without waiting for the policy")
	flag.Parse()

	if *keys == "" || *run == "" || *label == "" {
		log.Fatal("-keys, -run, and -label are required")
	}

	now := time.Now()
	dir := gechko.Dir{Path: *keys}

	ring, err := dir.Load(now)
	created := errors.Is(err, fs.ErrNotExist)
	if created {
		ring, err = gechko.NewKeyring(publicName, now)
	}
	if err != nil {
		log.Fatal(err)
	}

	if *rotate {
		if err := ring.Rotate(now); err != nil {
			log.Fatal(err)
		}
	}

	if err := dir.Save(ring); err != nil {
		log.Fatal(err)
	}

	list, err := ring.ConfigList()
	if err != nil {
		log.Fatal(err)
	}

	upcoming, err := gechko.MarshalConfigList(ring.Key(gechko.Next).Config)
	if err != nil {
		log.Fatal(err)
	}

	write(*run, *label+".b64", list)
	write(*run, "current.b64", list)
	write(*run, "upcoming.b64", upcoming)

	ids := map[string]uint8{}
	modes := map[string]string{}

	for _, s := range []gechko.Slot{gechko.Previous, gechko.Current, gechko.Next} {
		c, err := gechko.ParseConfig(ring.Key(s).Config)
		if err != nil {
			log.Fatal(err)
		}

		ids[s.String()] = c.ID
	}

	entries, err := os.ReadDir(*keys)
	if err != nil {
		log.Fatal(err)
	}

	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			log.Fatal(err)
		}

		modes[e.Name()] = info.Mode().Perm().String()
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"command":   "rotate",
		"label":     *label,
		"created":   created,
		"rotated":   *rotate,
		"configIDs": ids,
		"files":     modes,
	})
}

func write(dir, name string, list []byte) {
	err := os.WriteFile(filepath.Join(dir, name), []byte(base64.StdEncoding.EncodeToString(list)), 0o600)
	if err != nil {
		log.Fatal(err)
	}
}
