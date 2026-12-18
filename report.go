package antipatch

import "errors"

// Outcome описывает итог операции с файлом, независимо от шагов над буфером.
type Outcome string

const (
	Modified  Outcome = "modified"
	Unchanged Outcome = "unchanged"
	Missing   Outcome = "missing"
	Deferred  Outcome = "deferred"
	Failed    Outcome = "failed"
)

func (r PlanReport) Outcome(err error) Outcome {
	switch {
	case errors.Is(err, ErrPrimarySignatureAbsent):
		return Missing
	case isBusy(err):
		return Deferred
	case err != nil:
		return Failed
	case r.Modified:
		return Modified
	default:
		return Unchanged
	}
}
