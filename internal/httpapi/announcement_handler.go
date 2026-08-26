package httpapi

import (
	"net/http"

	"task259-rpkivalid/internal/model"
	"task259-rpkivalid/internal/service"
)

func createAnnouncement(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			SnapshotID string `json:"snapshot_id"`
			Prefix     string `json:"prefix"`
			ASN        string `json:"asn"`
		}
		if err := readJSON(r, &b); err != nil {
			writeError(w, 400, "bad request body")
			return
		}
		a, err := svc.AddAnnouncement(b.SnapshotID, b.Prefix, b.ASN)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 201, a)
	}
}

func listAnnouncements(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sid := r.URL.Query().Get("snapshot_id")
		var anns []*model.Announcement
		var err error
		if sid != "" {
			anns, err = svc.ListAnnouncements(sid)
		} else {
			anns, err = svc.ListAllAnnouncements()
		}
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, anns)
	}
}

func getAnnouncement(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, err := svc.GetAnnouncement(Params(r)["id"])
		if err != nil {
			writeError(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, a)
	}
}
