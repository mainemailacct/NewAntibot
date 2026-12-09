// Package contract holds the Go representation of the cross-service contracts:
// Redis keys/channels, NATS subjects, and the JSON payloads exchanged between
// the API, the edge and the ingest worker (architecture §9, §10).
package contract

import (
	"strings"
	"time"
)

// Contract constants.
const (
	// DefaultHostKey is the host component used for the shared default domain.
	DefaultHostKey = "_default"
	// ConfigEventsChannel is the Redis pub/sub channel carrying ConfigEvent messages.
	ConfigEventsChannel = "ab:config:events"
	// WhitelistKeyPrefix is the prefix of the per-org whitelist SETs (ab:whitelist:cidrs:{orgId}).
	WhitelistKeyPrefix = "ab:whitelist:cidrs:"
	// GlobalOrgID is the pseudo org of the platform-wide whitelist set; it applies to every org.
	GlobalOrgID = "_global"
	// WhitelistVersionKey is the Redis STRING int bumped on whitelist changes.
	WhitelistVersionKey = "ab:whitelist:version"
	// ConfigVersionKey is the Redis STRING int bumped on any link/domain change.
	ConfigVersionKey = "ab:config:version"
	// DecisionSubject is the NATS subject for decision events.
	DecisionSubject = "ab.events.decision.v1"
	// EventsStream is the JetStream stream holding ab.events.>.
	EventsStream = "AB_EVENTS"
	// EventsSubjects is the subject filter of EventsStream.
	EventsSubjects = "ab.events.>"
	// IngestConsumer is the durable consumer name of the ingest worker.
	IngestConsumer = "ab-ingest"
	// LinkConfigVersion is the current LinkConfig schema version ("v").
	LinkConfigVersion = 1
)

// WhitelistSetKey returns ab:whitelist:cidrs:{orgId}, the SET of CIDRs
// whitelisted for one org (GlobalOrgID: platform-wide).
func WhitelistSetKey(orgID string) string { return WhitelistKeyPrefix + orgID }

// LinkKey returns ab:link:{host}:{slug}. host is lowercased; an empty host maps
// to DefaultHostKey.
func LinkKey(host, slug string) string {
	return "ab:link:" + HostKey(host) + ":" + slug
}

// HostKey normalises a host for use in keys: lowercase, "_default" if empty.
func HostKey(host string) string {
	if host == "" {
		return DefaultHostKey
	}
	return strings.ToLower(host)
}

// LinkIDKey returns ab:linkid:{linkId} (value "{host}:{slug}").
func LinkIDKey(linkID string) string { return "ab:linkid:" + linkID }

// ClicksKey returns ab:link:clicks:{linkId}.
func ClicksKey(linkID string) string { return "ab:link:clicks:" + linkID }

// DomainKey returns ab:domain:{host}.
func DomainKey(host string) string { return "ab:domain:" + strings.ToLower(host) }

// FlaggedKey returns ab:ip:flagged:{ipHash}.
func FlaggedKey(ipHash string) string { return "ab:ip:flagged:" + ipHash }

// ChallengeNonceKey returns ab:chal:used:{nonce}.
func ChallengeNonceKey(nonce string) string { return "ab:chal:used:" + nonce }

// ProxyKeyPrefix is the prefix of l1proxy hot state keys (ab:px:*).
const ProxyKeyPrefix = "ab:px:"

// NotFoundMarkerKey is the 404 marker ab:nf:{linkId}:{ipHash} (STRING "1", TTL 600 s) set after a
// later-phase bot verdict on a notfound link (architecture 18.1).
func NotFoundMarkerKey(linkID, ipHash string) string { return "ab:nf:" + linkID + ":" + ipHash }

// NotFoundMarkerTTL is the lifetime of the 404 marker.
const NotFoundMarkerTTL = 600 * time.Second
