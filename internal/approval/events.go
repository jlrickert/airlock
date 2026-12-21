package approval

// Audit record types. A change's Subject is its ID, with the method and
// path it would run; a device login's is the client it named.
const (
	ChangeHeld     = "change_held"
	ChangeApproved = "change_approved"
	ChangeDenied   = "change_denied"
	DeviceApproved = "device_approved"
	DeviceDenied   = "device_denied"
)
