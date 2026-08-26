package httpapi

import (
	"time"

	"task259-rpkivalid/internal/service"
)

// New builds the HTTP router with every /api route registered.
func New(svc *service.Service) *Router {
	r := NewRouter()

	// Snapshots
	r.Handle("POST", "/api/snapshots", createSnapshot(svc))
	r.Handle("GET", "/api/snapshots", listSnapshots(svc))
	r.Handle("GET", "/api/snapshots/:id", getSnapshot(svc))
	r.Handle("POST", "/api/snapshots/:id/seal", sealSnapshot(svc))
	r.Handle("POST", "/api/snapshots/:id/lock-moment", lockMoment(svc))

	// Announcements
	r.Handle("POST", "/api/announcements", createAnnouncement(svc))
	r.Handle("GET", "/api/announcements", listAnnouncements(svc))
	r.Handle("GET", "/api/announcements/:id", getAnnouncement(svc))

	// ROAs
	r.Handle("POST", "/api/roas", createROA(svc))
	r.Handle("GET", "/api/roas", listROAs(svc))
	r.Handle("GET", "/api/roas/:id", getROA(svc))
	r.Handle("POST", "/api/roas/:id/revoke", revokeROA(svc))
	r.Handle("PATCH", "/api/roas/:id", updateROA(svc))

	// Certificates
	r.Handle("POST", "/api/certificates", createCertificate(svc))
	r.Handle("GET", "/api/certificates", listCertificates(svc))
	r.Handle("GET", "/api/certificates/:id", getCertificate(svc))
	r.Handle("POST", "/api/certificates/:id/revoke", revokeCertificate(svc))

	// Verification & coverage
	r.Handle("POST", "/api/verify", verify(svc))
	r.Handle("GET", "/api/verify/:id", verifyResults(svc))
	r.Handle("GET", "/api/coverage/:announcementId", coverageDetail(svc))

	// Conclusions
	r.Handle("POST", "/api/conclusions", createConclusion(svc))
	r.Handle("GET", "/api/conclusions", listConclusions(svc))
	r.Handle("GET", "/api/conclusions/:id", getConclusion(svc))
	r.Handle("POST", "/api/conclusions/:id/publish", publishConclusion(svc))

	// Self-check & health
	r.Handle("GET", "/api/selfcheck", selfCheck(svc))
	r.Handle("GET", "/api/health", health(svc))

	return r
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, s)
}
