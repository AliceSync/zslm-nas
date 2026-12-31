package ports

import "time"

// Bindings contains only live ports and the bounded trial lifetime. There is
// no session, trial ID or certificate in the restart record.
type Bindings struct {
	HTTPS      int   `json:"https"`
	HTTP       int   `json:"http,omitempty"`
	TrialHTTPS int   `json:"trialHttps,omitempty"`
	TrialHTTP  int   `json:"trialHttp,omitempty"`
	Until      int64 `json:"until,omitempty"`
}

func (s Status) Bindings() Bindings {
	b := Bindings{HTTPS: s.Port}
	if s.HTTP {
		b.HTTP = s.RedirectPort()
	}
	if s.Trial != nil {
		b.TrialHTTPS = s.Trial.Port
		if !s.TrialHTTPUnavailable {
			b.TrialHTTP = s.Trial.RedirectPort()
		}
		b.Until = s.Deadline.UnixMilli()
	}
	return b
}

// Validate in the privileged process too. Do not accept arbitrary additions
// to the mandatory allow list from a stale file.
func (b Bindings) Valid(now time.Time) bool {
	if b.HTTPS == 0 || (Config{Port: b.HTTPS, HTTPPort: b.HTTP}).validate() != nil {
		return false
	}
	if b.TrialHTTPS == 0 {
		return b.TrialHTTP == 0 && b.Until == 0
	}
	return (b.TrialHTTP != 0 || b.HTTP == 0) && b.TrialHTTPS != b.HTTP && b.TrialHTTP != b.HTTPS && (Config{Port: b.TrialHTTPS, HTTPPort: b.TrialHTTP}).validate() == nil &&
		b.Until > 0 && b.Until <= now.Add(trialTime+time.Second).UnixMilli()
}
func (b Bindings) Active(now time.Time) Bindings {
	if now.UnixMilli() >= b.Until {
		b.TrialHTTPS, b.TrialHTTP, b.Until = 0, 0, 0
	}
	return b
}
