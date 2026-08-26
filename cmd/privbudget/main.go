// Command privbudget is the entry point for the RPKI route-authorization
// verification service. It runs either as a long-lived HTTP server
// (--addr / --db) or, with --smoke-test, as a self-contained verification that
// builds a dataset, evaluates it, persists it, reopens the database and asserts
// the state survived the restart — exiting 0 on success.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"task259-rpkivalid/internal/httpapi"
	"task259-rpkivalid/internal/service"
	"task259-rpkivalid/internal/store"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	dbPath := flag.String("db", "rpkivalid.db", "SQLite database path")
	smoke := flag.Bool("smoke-test", false, "run the self-contained persistence smoke test and exit")
	flag.Parse()

	if *smoke {
		if err := runSmoke(); err != nil {
			log.Fatalf("smoke-test FAILED: %v", err)
		}
		fmt.Println("smoke-test OK: dataset built, verified, persisted and recovered after restart")
		os.Exit(0)
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer st.Close()

	svc := service.New(st)
	router := httpapi.New(svc)
	fmt.Printf("rpki-route-authorization listening on %s (db=%s)\n", *addr, *dbPath)
	if err := http.ListenAndServe(*addr, router); err != nil {
		log.Fatalf("server: %v", err)
	}
}

// runSmoke exercises the full lifecycle against a temporary database and proves
// that the verdict and conclusion survive a process-restart (close + reopen).
func runSmoke() error {
	dir, err := os.MkdirTemp("", "rpkivalid-smoke")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	dbFile := filepath.Join(dir, "smoke.db")

	// --- First session: build, verify, tighten, conclude, seal. ---
	st, err := store.Open(dbFile)
	if err != nil {
		return err
	}
	svc := service.New(st)
	now := time.Now().UTC()

	snap, err := svc.CreateSnapshot("smoke-snapshot")
	if err != nil {
		return err
	}
	root, err := svc.AddCertificate("ROOT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), true)
	if err != nil {
		return err
	}
	inter, err := svc.AddCertificate("INT", "ROOT", now.Add(-time.Hour), now.Add(time.Hour), false)
	if err != nil {
		return err
	}
	roa, err := svc.AddROA("10.0.0.0/16", 20, "65001", inter.ID, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		return err
	}
	if _, err := svc.AddAnnouncement(snap.ID, "10.0.0.0/24", "65001"); err != nil {
		return err
	}

	res, err := svc.Verify(snap.ID)
	if err != nil {
		return err
	}
	if len(res) != 1 || res[0].Valid || res[0].Reason != "max_length_exceeded" {
		return fmt.Errorf("expected max_length_exceeded, got %+v", res)
	}

	// Tighten the ROA: /24 is now permitted.
	if err := svc.UpdateROA(roa.ID, 28, "active"); err != nil {
		return err
	}
	res, err = svc.Verify(snap.ID)
	if err != nil {
		return err
	}
	if !res[0].Valid || res[0].Reason != "valid" {
		return fmt.Errorf("expected valid after tightening, got %+v", res)
	}

	concl, err := svc.CreateConclusion(snap.ID)
	if err != nil {
		return err
	}
	if err := svc.PublishConclusion(concl.ID); err != nil {
		return err
	}
	if err := svc.Seal(snap.ID); err != nil {
		return err
	}
	_ = root

	// Close, then reopen the SAME database file to prove restart recovery.
	if err := st.Close(); err != nil {
		return err
	}
	st2, err := store.Open(dbFile)
	if err != nil {
		return err
	}
	defer st2.Close()
	svc2 := service.New(st2)

	snap2, err := svc2.GetSnapshot(snap.ID)
	if err != nil {
		return err
	}
	if snap2.Status != "sealed" {
		return fmt.Errorf("snapshot not recovered as sealed: %s", snap2.Status)
	}
	anns, err := svc2.ListAnnouncements(snap.ID)
	if err != nil {
		return err
	}
	if len(anns) != 1 || anns[0].Status != "matched" {
		return fmt.Errorf("announcement not recovered as matched: %+v", anns)
	}
	concl2, err := svc2.GetConclusion(concl.ID)
	if err != nil {
		return err
	}
	if concl2.Status != "published" {
		return fmt.Errorf("conclusion not recovered as published: %s", concl2.Status)
	}
	return nil
}
