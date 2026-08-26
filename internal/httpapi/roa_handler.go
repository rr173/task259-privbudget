package httpapi

import (
	"net/http"

	"task259-rpkivalid/internal/model"
	"task259-rpkivalid/internal/service"
)

func createROA(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Prefix        string `json:"prefix"`
			MaxLength     int    `json:"max_length"`
			ASN           string `json:"asn"`
			SigningCertID string `json:"signing_cert_id"`
			NotBefore     string `json:"not_before"`
			NotAfter      string `json:"not_after"`
		}
		if err := readJSON(r, &b); err != nil {
			writeError(w, 400, "bad request body")
			return
		}
		nb, err := parseTime(b.NotBefore)
		if err != nil {
			writeError(w, 400, "invalid not_before")
			return
		}
		na, err := parseTime(b.NotAfter)
		if err != nil {
			writeError(w, 400, "invalid not_after")
			return
		}
		roa, err := svc.AddROA(b.Prefix, b.MaxLength, b.ASN, b.SigningCertID, nb, na)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 201, roa)
	}
}

func listROAs(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		roas, err := svc.ListROAs()
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, roas)
	}
}

func getROA(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		roa, err := svc.GetROA(Params(r)["id"])
		if err != nil {
			writeError(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, roa)
	}
}

func revokeROA(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Reason string `json:"reason"`
		}
		_ = readJSON(r, &b)
		if err := svc.RevokeROA(Params(r)["id"], b.Reason); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"status": "revoked", "id": Params(r)["id"]})
	}
}

func updateROA(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			MaxLength int    `json:"max_length"`
			Status    string `json:"status"`
		}
		if err := readJSON(r, &b); err != nil {
			writeError(w, 400, "bad request body")
			return
		}
		if err := svc.UpdateROA(Params(r)["id"], b.MaxLength, model.ROAStatus(b.Status)); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"status": "updated", "id": Params(r)["id"]})
	}
}
