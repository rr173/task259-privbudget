package httpapi

import (
	"net/http"

	"task259-rpkivalid/internal/service"
)

func verify(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			SnapshotID string `json:"snapshot_id"`
		}
		if err := readJSON(r, &b); err != nil {
			writeError(w, 400, "bad request body")
			return
		}
		results, err := svc.Verify(b.SnapshotID)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		snap, _ := svc.GetSnapshot(b.SnapshotID)
		writeJSON(w, 200, map[string]interface{}{
			"snapshot_id": b.SnapshotID,
			"status":      snap.Status,
			"results":     results,
		})
	}
}

func verifyResults(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		results, err := svc.ComputeResults(Params(r)["id"])
		if err != nil {
			writeError(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, map[string]interface{}{
			"snapshot_id": Params(r)["id"],
			"results":     results,
		})
	}
}

func coverageDetail(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		res, err := svc.CoverageForAnnouncement(Params(r)["announcementId"])
		if err != nil {
			writeError(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, res)
	}
}
