package sim

import (
	"encoding/json"
	"net/http"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
)

const maxBody = 16 << 10

// Handler serves POST /api/sms/simulate. Callers need at least the Viewer role;
// browser writes are CSRF-protected exactly as in the roaming-core UI.
func (s *Simulator) Handler(authn auth.Authenticator) http.Handler {
	guard := &auth.Guard{Authn: authn}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req Request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Simulate(req))
	})
	return auth.SecurityHeaders(auth.CSRF(guard.Require(auth.Viewer, h)))
}
