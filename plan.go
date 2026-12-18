package antipatch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"antipatch/inspection"
)

// ErrPrimarySignatureAbsent возвращается, если в файле отсутствует целевая сигнатура обязательного трансформера.
var ErrPrimarySignatureAbsent = errors.New("primary signature not found in binary")

// StepState отражает итог выполнения одного трансформера.
type StepState string

const (
	StepApplied  StepState = "applied"
	StepRestored StepState = "restored"
	StepNoOp     StepState = "noop"
	StepSkipped  StepState = "skipped"
	StepFailed   StepState = "failed"
)

// StepReport описывает результат работы отдельного трансформера над буфером.
type StepReport struct {
	Name    string
	State   StepState
	Count   int
	Details string
	Err     error
}

// Transformer задаёт единицу обратимой модификации бинарного буфера фиксированной длины.
type Transformer interface {
	Name() string
	Required() bool
	Apply(buf []byte) StepReport
	Restore(buf []byte) StepReport
}

// Plan объединяет упорядоченный набор трансформеров, выполняемых в рамках одной транзакции записи.
type Plan struct {
	steps []Transformer
}

// NewPlan создаёт план из переданных трансформеров.
func NewPlan(steps ...Transformer) *Plan {
	return &Plan{steps: steps}
}

// PlanReport хранит шаги в памяти, даже если операция прервалась.
// Modified подтверждает успешную замену файла на диске.
type PlanReport struct {
	Path     string
	Modified bool
	Steps    []StepReport
}

// Engine управляет инспекцией и транзакционным выполнением Plan с блокировками и атомарной записью.
type Engine struct {
	opts    Options
	plan    *Plan
	catalog *inspection.Catalog
}

// NewEngine валидирует Options и собирает стандартный план (строковые трансформеры + PE64-хуки).
func NewEngine(opts Options) (*Engine, error) {
	if err := opts.NormalizeAndValidate(); err != nil {
		return nil, err
	}

	steps := []Transformer{
		NewLiteralTransformer("availability-field", opts.FieldOld, opts.FieldNew, true),
	}
	if opts.ProxyEnvOld != "" {
		steps = append(steps, NewLiteralTransformer("proxy-env", opts.ProxyEnvOld, opts.ProxyEnvNew, false))
	}
	if opts.EnablePEHooks {
		steps = append(steps, NewPEProxyTransformer(opts.AllowedPorts))
	}

	return &Engine{
		opts:    opts,
		plan:    NewPlan(steps...),
		catalog: NewInspector(opts.FieldOld, opts.FieldNew),
	}, nil
}

// Patch применяет план к файлу в рамках одной межпроцессной блокировки и одной атомарной записи.
func (e *Engine) Patch(ctx context.Context, filePath string) (PlanReport, error) {
	return e.execute(ctx, filePath, true)
}

// Restore откатывает план в обратном порядке трансформеров в рамках одной атомарной записи.
func (e *Engine) Restore(ctx context.Context, filePath string) (PlanReport, error) {
	return e.execute(ctx, filePath, false)
}

func (e *Engine) execute(ctx context.Context, filePath string, forward bool) (PlanReport, error) {
	report := PlanReport{Path: filePath}

	lockCtx, cancel := context.WithTimeout(ctx, e.opts.LockTimeout)
	defer cancel()

	lock, err := acquireInterprocessLock(lockCtx, filePath)
	if err != nil {
		return report, fmt.Errorf("lock %s: %w", filePath, err)
	}
	defer lock.Close()

	data, err := os.ReadFile(filePath)
	if err != nil {
		return report, err
	}
	steps, pending, err := e.plan.evaluate(data, forward)
	report.Steps = steps
	if err != nil || !pending {
		return report, err
	}
	if err := replaceFileAtomically(filePath, data, e.opts.TerminateHolders, e.opts.Logger); err != nil {
		return report, err
	}
	report.Modified = true
	e.catalog.Forget(filePath)
	return report, nil
}

// evaluate работает только с буфером. Обратный обход не меняет общий план.
func (p *Plan) evaluate(data []byte, forward bool) ([]StepReport, bool, error) {
	order, run, changed := p.steps, Transformer.Apply, StepApplied
	if !forward {
		order = slices.Clone(order)
		slices.Reverse(order)
		run, changed = Transformer.Restore, StepRestored
	}
	var pending bool
	results := make([]StepReport, 0, len(order))
	for _, step := range order {
		result := run(step, data)
		results = append(results, result)
		if result.Err != nil && (step.Required() || errors.Is(result.Err, ErrInvalidManifest)) {
			return results, false, result.Err
		}
		pending = pending || result.State == changed
	}
	return results, pending, nil
}
