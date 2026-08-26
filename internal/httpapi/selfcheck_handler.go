package httpapi

import (
	"net/http"

	"task259-rpkivalid/internal/service"
)

func selfCheck(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		report, err := svc.SelfCheck()
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, report)
	}
}

func health(svc *service.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok", "service": "rpki-route-authorization"})
	}
}
