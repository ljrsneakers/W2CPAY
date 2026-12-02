package finalityanchorwitnesspromotionenablev3

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestPromotionEnableCoreImportsRemainPureV3(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime caller unavailable")
	}
	directory := filepath.Dir(file)
	packages, err := parser.ParseDir(token.NewFileSet(), directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"context": true, "crypto/subtle": true, "errors": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2":   true,
	}
	for _, source := range packages["finalityanchorwitnesspromotionenablev3"].Files {
		for _, imported := range source.Imports {
			path, _ := strconv.Unquote(imported.Path.Value)
			if !allowed[path] {
				t.Fatalf("core production import is not frozen: %s", path)
			}
		}
	}
}
