package app

import (
	"errors"
	"fmt"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
)

// buildAuth constructs the admin authenticator. Disabled mode fails closed for
// non-loopback clients; token and OIDC modes provide RBAC.
func buildAuth(o *Options) (auth.Authenticator, error) {
	switch o.AuthMode {
	case "token":
		tok := o.getenv("SMSC_ADMIN_TOKEN")
		if tok == "" {
			return nil, errors.New("-auth token requires SMSC_ADMIN_TOKEN")
		}
		return auth.NewStatic([]auth.Token{{Value: tok, Subject: "admin-token", Role: auth.Admin}}, nil)
	case "oidc":
		pairs, err := parseRoleMap(o.OIDCRoleMap)
		if err != nil {
			return nil, err
		}
		rm := map[string]auth.Role{}
		for _, p := range pairs {
			r, err := auth.ParseRole(p[1])
			if err != nil {
				return nil, fmt.Errorf("role map: %w", err)
			}
			rm[p[0]] = r
		}
		return auth.NewOIDC(auth.OIDCConfig{Issuer: o.OIDCIssuer, Audience: o.OIDCAudience, RoleMap: rm})
	}
	return auth.Disabled{}, nil
}
