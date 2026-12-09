package registry

import "antibot/decision/signal"

func newRC(org string) *signal.RequestContext {
	return &signal.RequestContext{OrgID: org, RequestID: "r"}
}
