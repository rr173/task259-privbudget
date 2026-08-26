package httpapi

import (
	"net/http"

	"task259-rpkivalid/internal/service"
)

func createCertificate(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			SubjectKeyID  string `json:"subject_key_id"`
			IssuerKeyID   string `json:"issuer_key_id"`
			NotBefore     string `json:"not_before"`
			NotAfter      string `json:"not_after"`
			IsTrustAnchor bool   `json:"is_trust_anchor"`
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
		c, err := svc.AddCertificate(b.SubjectKeyID, b.IssuerKeyID, nb, na, b.IsTrustAnchor)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 201, c)
	}
}

func listCertificates(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		certs, err := svc.ListCertificates()
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, certs)
	}
}

func getCertificate(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := svc.GetCertificate(Params(r)["id"])
		if err != nil {
			writeError(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, c)
	}
}

func revokeCertificate(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Reason string `json:"reason"`
		}
		_ = readJSON(r, &b)
		if err := svc.RevokeCertificate(Params(r)["id"], b.Reason); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"status": "revoked", "id": Params(r)["id"]})
	}
}
