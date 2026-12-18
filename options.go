package antipatch

import (
	"errors"
	"log/slog"
	"slices"
	"time"
)

// SessionRunner определяет стратегию запуска GUI-приложения в интерактивной сессии пользователя
// (используется, когда вызывающий процесс работает в Session 0 или с повышенными правами).
type SessionRunner interface {
	RunInUserSession(exePath string) error
}

// Options задаёт все параметры работы библиотеки без использования глобального состояния.
type Options struct {
	// FieldOld / FieldNew — пара ASCII-строк строго одинаковой длины (по умолчанию "ineligible" -> "q9z_bypass").
	FieldOld string
	FieldNew string

	// ProxyEnvOld / ProxyEnvNew — пара ASCII-строк строго одинаковой длины (по умолчанию "https_proxy" -> "NETBR_PROXY").
	// Если обе пустые, переименование переменной прокси отключается.
	ProxyEnvOld string
	ProxyEnvNew string

	// AllowedPorts — TCP-порты на 127.0.0.1, разрешаемые хуком safeDialControl.
	// Если список пуст, хук safeDialControl пропускается.
	AllowedPorts []uint16

	// EnablePEHooks включает патчинг встроенного Go sandbox-прокси (proxy.New и safeDialControl).
	EnablePEHooks bool

	// TerminateHolders разрешает завершать процессы, удерживающие файл при блокировке записи.
	TerminateHolders bool

	// LockTimeout — таймаут ожидания межпроцессной файловой блокировки (по умолчанию 10s).
	LockTimeout time.Duration

	// Logger — опциональный структурированный логгер.
	Logger *slog.Logger

	// SessionRunner — стратегия интерактивного запуска (по умолчанию Win32SessionRunner).
	SessionRunner SessionRunner
}

// DefaultOptions возвращает безопасную конфигурацию по умолчанию.
func DefaultOptions() Options {
	return Options{
		FieldOld:         "ineligible",
		FieldNew:         "q9z_bypass",
		ProxyEnvOld:      "https_proxy",
		ProxyEnvNew:      "NETBR_PROXY",
		AllowedPorts:     []uint16{10808, 10809},
		EnablePEHooks:    true,
		TerminateHolders: true,
		LockTimeout:      10 * time.Second,
		SessionRunner:    Win32SessionRunner{},
	}
}

// NormalizeAndValidate проверяет корректность параметров и нормализует значения по умолчанию.
func (o *Options) NormalizeAndValidate() error {
	if err := validateASCIISwap("Field", o.FieldOld, o.FieldNew, true); err != nil {
		return err
	}
	if o.ProxyEnvOld != "" || o.ProxyEnvNew != "" {
		if err := validateASCIISwap("ProxyEnv", o.ProxyEnvOld, o.ProxyEnvNew, true); err != nil {
			return err
		}
	}
	if o.LockTimeout <= 0 {
		o.LockTimeout = 10 * time.Second
	}
	if o.SessionRunner == nil {
		o.SessionRunner = Win32SessionRunner{}
	}
	if len(o.AllowedPorts) > 0 {
		ports := slices.Clone(o.AllowedPorts)
		slices.Sort(ports)
		o.AllowedPorts = slices.Compact(ports)
	}
	return nil
}

func validateASCIISwap(label, oldVal, newVal string, required bool) error {
	if !required && oldVal == "" && newVal == "" {
		return nil
	}
	if oldVal == "" || len(oldVal) != len(newVal) {
		return errors.New("antipatch: " + label + "Old and " + label + "New must be non-empty and have equal length")
	}
	if oldVal == newVal {
		return errors.New("antipatch: " + label + "Old and " + label + "New must be different")
	}
	for i := 0; i < len(oldVal); i++ {
		if oldVal[i] >= 0x80 || newVal[i] >= 0x80 {
			return errors.New("antipatch: " + label + " values must be plain ASCII")
		}
	}
	return nil
}