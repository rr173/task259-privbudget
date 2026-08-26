package httpapi

import (
	"net/http"

	"task259-rpkivalid/internal/service"
)

func createConclusion(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			SnapshotID string `json:"snapshot_id"`
		}
		if err := readJSON(r, &b); err != nil {
			writeError(w, 400, "bad request body")
			return
		}
		c, err := svc.CreateConclusion(b.SnapshotID)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 201, c)
	}
}

func listConclusions(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cs, err := svc.ListConclusions()
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, cs)
	}
}

func getConclusion(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := svc.GetConclusion(Params(r)["id"])
		if err != nil {
			writeError(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, c)
	}
}

func publishConclusion(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := svc.PublishConclusion(Params(r)["id"]); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"status": "published", "id": Params(r)["id"]})
	}
}
