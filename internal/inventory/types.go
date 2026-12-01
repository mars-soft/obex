package inventory

import "time"

type Readiness string

const (
	ReadinessHotSwap       Readiness = "hot-swap"
	ReadinessConfigSwap    Readiness = "config-swap"
	ReadinessAPIRotate     Readiness = "api-rotate"
	ReadinessNeedsRefactor Readiness = "needs-refactor"
	ReadinessVendorLocked  Readiness = "vendor-locked"
)

type Asset struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Scope         string            `json:"scope"`
	Location      string            `json:"location"`
	Slot          string            `json:"slot"`
	CurrentAlg    string            `json:"currentAlg"`
	KeyID         string            `json:"keyId,omitempty"`
	Readiness     Readiness         `json:"readiness"`
	Connector     string            `json:"connector"`
	VaultRef      string            `json:"vaultRef,omitempty"`
	BrokerRef     string            `json:"brokerRef,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
	LastScannedAt time.Time         `json:"lastScannedAt"`
	LastRotatedAt *time.Time        `json:"lastRotatedAt,omitempty"`
}

type Snapshot struct {
	UpdatedAt       time.Time            `json:"updatedAt"`
	Assets          []Asset              `json:"assets"`
	RotationHistory map[string]time.Time `json:"rotationHistory,omitempty"`
}

type AuditEntry struct {
	Seq       int64     `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	AssetID   string    `json:"assetId,omitempty"`
	Phase     string    `json:"phase,omitempty"`
	BeforeAlg string    `json:"beforeAlg,omitempty"`
	AfterAlg  string    `json:"afterAlg,omitempty"`
	BeforeKid string    `json:"beforeKid,omitempty"`
	AfterKid  string    `json:"afterKid,omitempty"`
	Status    string    `json:"status"`
	Detail    string    `json:"detail,omitempty"`
	PrevHash  string    `json:"prevHash"`
	EntryHash string    `json:"entryHash"`
	Signature string    `json:"signature"`
}
