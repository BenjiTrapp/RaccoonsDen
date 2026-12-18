package weblog

// Geolocation and ASN lookup, from an operator-supplied MaxMind-format
// database.
//
// NOTHING IS DOWNLOADED AND NOTHING IS BUNDLED. A GeoLite2 or DB-IP file is
// licensed, is several tens of megabytes, and belongs to whoever obtained it —
// the same reason no Microsoft binary is committed to this repository. So this
// reads a path the operator gives it, and when no path is given the two panels
// that need it report WHY rather than showing an empty box or, worse, a guessed
// country.
//
// A placeholder until the reader lands: Open() refuses with the reason, which
// is the honest state of this file rather than a stub that returns zero values.

import (
	"errors"
	"net"
)

// GeoLoc is what a lookup yields.
type GeoLoc struct {
	Continent string
	Country   string
	City      string
	ASN       uint32
	ASOrg     string
}

// GeoDB is an opened database.
type GeoDB struct {
	paths []string
}

// ErrNoGeoReader is returned until the MaxMind-format reader is implemented.
var ErrNoGeoReader = errors.New("the MaxMind-format database reader is not implemented yet; " +
	"the geo and ASN panels report themselves unavailable, which is the honest state")

// OpenGeo opens one or more database files.
func OpenGeo(paths ...string) (*GeoDB, error) {
	if len(paths) == 0 {
		return nil, errors.New("no database path given")
	}
	return nil, ErrNoGeoReader
}

// Lookup resolves an address.
func (g *GeoDB) Lookup(ip string) (GeoLoc, bool) {
	if g == nil || net.ParseIP(ip) == nil {
		return GeoLoc{}, false
	}
	return GeoLoc{}, false
}
