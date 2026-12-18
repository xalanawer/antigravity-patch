package antipatch

import (
	"os"
	"path/filepath"
	"strings"
)

// LocateTargets принимает путь к отдельному .exe или к корню установки Antigravity
// и возвращает дедуплицированный список существующих целевых бинарников.
func LocateTargets(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{filepath.Clean(path)}, nil
	}

	root := filepath.Clean(path)
	resDir := filepath.Join(root, "resources")
	scanDirs := []string{
		filepath.Join(resDir, "bin"),
		filepath.Join(resDir, "app", "extensions", "antigravity", "bin"),
	}

	seen := make(map[string]struct{})
	var targets []string
	register := func(p string) {
		st, err := os.Stat(p)
		if err != nil || st.IsDir() {
			return
		}
		clean := filepath.Clean(p)
		key := strings.ToLower(clean)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		targets = append(targets, clean)
	}

	// 1. CLI в корне установки.
	register(filepath.Join(root, "agy.exe"))

	// 2. language_server*.exe в каталогах ресурсов и расширения antigravity.
	for _, dir := range scanDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			lower := strings.ToLower(entry.Name())
			if strings.HasPrefix(lower, "language_server") && strings.HasSuffix(lower, ".exe") {
				register(filepath.Join(dir, entry.Name()))
			}
		}
	}

	// 3. %USERPROFILE%\.gemini\bin\agy.exe при наличии расширения agy.
	agyExt := filepath.Join(resDir, "app", "extensions", "agy")
	if st, err := os.Stat(agyExt); err == nil && st.IsDir() {
		home := os.Getenv("USERPROFILE")
		if home == "" {
			home, _ = os.UserHomeDir()
		}
		if home != "" {
			register(filepath.Join(home, ".gemini", "bin", "agy.exe"))
		}
	}

	return targets, nil
}
