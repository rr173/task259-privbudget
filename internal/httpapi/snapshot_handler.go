package httpapi

import (
	"net/http"

	"task259-rpkivalid/internal/service"
)

func createSnapshot(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Name string `json:"name"`
		}
		if err := readJSON(r, &b); err != nil {
			writeError(w, 400, "bad request body")
			return
		}
		snap, err := svc.CreateSnapshot(b.Name)
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 201, snap)
	}
}

func listSnapshots(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snaps, err := svc.ListSnapshots()
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, snaps)
	}
}

func getSnapshot(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snap, err := svc.GetSnapshot(Params(r)["id"])
		if err != nil {
			writeError(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, snap)
	}
}

func sealSnapshot(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := Params(r)["id"]
		if err := svc.Seal(id); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"status": "sealed", "id": id})
	}
}

func lockMoment(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := Params(r)["id"]
		var b struct {
			Moment string `json:"moment"`
		}
		if err := readJSON(r, &b); err != nil {
			writeError(w, 400, "bad request body")
			return
		}
		m, err := parseTime(b.Moment)
		if err != nil {
			writeError(w, 400, "invalid moment, expected RFC3339")
			return
		}
		if err := svc.LockMoment(id, m); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"status": "moment_locked", "id": id})
	}
}
