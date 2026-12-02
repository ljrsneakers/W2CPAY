package finalityanchorwitnesshsmbrokerv3

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func TestHSMBrokerAssemblyExportedSurfacesAreExactV3(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("HSM broker caller unavailable")
	}
	repository := filepath.Dir(filepath.Dir(filepath.Dir(current)))
	for packageName, want := range map[string][]string{
		"finalityanchorwitnesshsmbrokerv3":       hsmBrokerCoreSurfaceV3(),
		"finalityanchorwitnesshsmbrokerhttpv3":   hsmBrokerHTTPSurfaceV3(),
		"finalityanchorwitnesshsmbrokerserverv3": hsmBrokerServerSurfaceV3(),
	} {
		got := hsmBrokerExportedSurfaceV3(t, filepath.Join(repository, "internal", packageName), packageName)
		sort.Strings(want)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("%s exported surface drifted\ngot:\n%s\nwant:\n%s",
				packageName, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

func hsmBrokerExportedSurfaceV3(t *testing.T, directory, packageName string) []string {
	t.Helper()
	packages, err := parser.ParseDir(token.NewFileSet(), directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages[packageName]
	if pkg == nil {
		t.Fatalf("production package missing: %s", packageName)
	}
	entries := []string{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if !ast.IsExported(value.Name.Name) {
					continue
				}
				signature := hsmBrokerFunctionTypeV3(value.Type)
				if value.Recv == nil {
					entries = append(entries, "function "+value.Name.Name+" "+signature)
					continue
				}
				receiver := hsmBrokerReceiverV3(value)
				if receiver != "" {
					entries = append(entries, "method "+receiver+"."+value.Name.Name+" "+signature)
				}
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typed := specification.(type) {
					case *ast.TypeSpec:
						if !ast.IsExported(typed.Name.Name) {
							continue
						}
						entries = append(entries, "type "+typed.Name.Name)
						if typed.Assign.IsValid() {
							entries = append(entries, "alias "+typed.Name.Name)
						}
						switch shape := typed.Type.(type) {
						case *ast.StructType:
							entries = append(entries, "struct "+typed.Name.Name)
							for _, field := range shape.Fields.List {
								if len(field.Names) == 0 {
									entries = append(entries, "embedded "+typed.Name.Name+" "+hsmBrokerTypeV3(field.Type))
								}
								for _, name := range field.Names {
									if !ast.IsExported(name.Name) {
										continue
									}
									entry := "field " + typed.Name.Name + "." + name.Name + " " + hsmBrokerTypeV3(field.Type)
									if field.Tag != nil {
										entry += " tag=" + field.Tag.Value
									}
									entries = append(entries, entry)
								}
							}
						case *ast.InterfaceType:
							entries = append(entries, "interface-type "+typed.Name.Name)
							for _, method := range shape.Methods.List {
								if len(method.Names) == 0 {
									entries = append(entries, "interface-embedded "+typed.Name.Name+" "+hsmBrokerTypeV3(method.Type))
								}
								for _, name := range method.Names {
									if ast.IsExported(name.Name) {
										entries = append(entries, "interface "+typed.Name.Name+"."+name.Name+" "+hsmBrokerTypeV3(method.Type))
									}
								}
							}
						case *ast.Ident:
							entries = append(entries, "underlying "+typed.Name.Name+" "+shape.Name)
						}
					case *ast.ValueSpec:
						for index, name := range typed.Names {
							if !ast.IsExported(name.Name) {
								continue
							}
							kind := "variable "
							if value.Tok == token.CONST {
								kind = "constant "
							}
							declaredType := "<inferred>"
							if typed.Type != nil {
								declaredType = hsmBrokerTypeV3(typed.Type)
							}
							initializer := "<none>"
							if index < len(typed.Values) {
								initializer = hsmBrokerExpressionV3(typed.Values[index])
							} else if len(typed.Values) == 1 {
								initializer = hsmBrokerExpressionV3(typed.Values[0])
							}
							entries = append(entries, kind+name.Name+" type="+declaredType+" value="+initializer)
						}
					}
				}
			}
		}
	}
	sort.Strings(entries)
	return entries
}

func hsmBrokerReceiverV3(function *ast.FuncDecl) string {
	if function.Recv == nil || len(function.Recv.List) != 1 {
		return ""
	}
	return hsmBrokerTypeV3(function.Recv.List[0].Type)
}

func hsmBrokerExpressionV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.BasicLit:
		return value.Value
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return hsmBrokerExpressionV3(value.X) + "." + value.Sel.Name
	case *ast.BinaryExpr:
		return hsmBrokerExpressionV3(value.X) + value.Op.String() + hsmBrokerExpressionV3(value.Y)
	case *ast.ParenExpr:
		return "(" + hsmBrokerExpressionV3(value.X) + ")"
	case *ast.CallExpr:
		arguments := make([]string, 0, len(value.Args))
		for _, argument := range value.Args {
			arguments = append(arguments, hsmBrokerExpressionV3(argument))
		}
		return hsmBrokerExpressionV3(value.Fun) + "(" + strings.Join(arguments, ",") + ")"
	default:
		return "<unsupported>"
	}
}

func hsmBrokerFunctionTypeV3(function *ast.FuncType) string {
	return "func(" + strings.Join(hsmBrokerFieldTypesV3(function.Params), ",") + ")" + hsmBrokerResultsV3(function.Results)
}

func hsmBrokerResultsV3(results *ast.FieldList) string {
	values := hsmBrokerFieldTypesV3(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func hsmBrokerFieldTypesV3(fields *ast.FieldList) []string {
	if fields == nil {
		return nil
	}
	values := []string{}
	for _, field := range fields.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		for index := 0; index < count; index++ {
			values = append(values, hsmBrokerTypeV3(field.Type))
		}
	}
	return values
}

func hsmBrokerTypeV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return hsmBrokerTypeV3(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + hsmBrokerTypeV3(value.X)
	case *ast.ParenExpr:
		return hsmBrokerTypeV3(value.X)
	case *ast.ArrayType:
		if value.Len == nil {
			return "[]" + hsmBrokerTypeV3(value.Elt)
		}
		return "[fixed]" + hsmBrokerTypeV3(value.Elt)
	case *ast.FuncType:
		return hsmBrokerFunctionTypeV3(value)
	case *ast.Ellipsis:
		return "..." + hsmBrokerTypeV3(value.Elt)
	default:
		return "<unsupported>"
	}
}

func hsmBrokerCoreSurfaceV3() []string {
	return []string{
		"function NewV3 func(*intent.CreatorV2,*dispatch.DispatcherV2)(*BrokerV3,error)",
		"method ResultV3.StatusV3 func()(StatusV3,error)",
		"method *BrokerV3.SubmitV3 func(context.Context,intent.IntentSpecV2)ResultV3",
		"method *BrokerV3.ShutdownV3 func(context.Context)error",
		"method *concretePipelineV3.CreateV3 func(context.Context,intent.IntentSpecV2)(intent.CreationStatusV2,dispatchGrantV3,error)",
		"method *concretePipelineV3.DispatchV3 func(context.Context,dispatchGrantV3)error",
		"method *concretePipelineV3.ShutdownV3 func(context.Context)error",
		"type StatusV3", "underlying StatusV3 string", "type ResultV3", "struct ResultV3",
		"type BrokerV3", "struct BrokerV3",
		"constant StatusDispatchedV3 type=StatusV3 value=\"DISPATCHED_OBSERVED\"",
		"constant StatusResolveOnlyV3 type=StatusV3 value=\"RESOLVE_ONLY\"",
		"constant StatusUnknownV3 type=StatusV3 value=\"UNKNOWN\"",
		"constant StatusUnavailableV3 type=StatusV3 value=\"UNAVAILABLE\"",
		"constant StatusConflictManualV3 type=StatusV3 value=\"CONFLICT_MANUAL\"",
		"variable ErrBrokerInvariantV3 type=<inferred> value=errors.New(\"witness HSM broker invariant\")",
	}
}

func hsmBrokerHTTPSurfaceV3() []string {
	return []string{
		"function NewV3 func(*broker.BrokerV3,PeerAuthorityV3)(*HandlerV3,error)",
		"function NewMTLSPeerAuthorityV3 func(MTLSConfigV3)(*MTLSPeerAuthorityV3,error)",
		"method *HandlerV3.ServeHTTP func(http.ResponseWriter,*http.Request)",
		"method *MTLSPeerAuthorityV3.ServerTLSConfigV3 func()(*tls.Config,error)",
		"method *MTLSPeerAuthorityV3.CurrentPeerV3 func(*http.Request)(PeerV3,error)",
		"method concreteSubmitterV3.SubmitStatusV3 func(*http.Request,intent.IntentSpecV2)(broker.StatusV3,error)",
		"type PeerV3", "struct PeerV3", "field PeerV3.PeerID string", "field PeerV3.AllowedPrincipalID string",
		"type PeerAuthorityV3", "interface-type PeerAuthorityV3",
		"interface PeerAuthorityV3.CurrentPeerV3 func(*http.Request)(PeerV3,error)",
		"type HandlerV3", "struct HandlerV3",
		"type PeerBindingV3", "struct PeerBindingV3", "field PeerBindingV3.ClientSPKISHA256 string",
		"field PeerBindingV3.PeerID string", "field PeerBindingV3.AllowedPrincipalID string",
		"type MTLSConfigV3", "struct MTLSConfigV3", "field MTLSConfigV3.ClientRootCertificatesDER [][]byte",
		"field MTLSConfigV3.PeerBindings []PeerBindingV3", "type MTLSPeerAuthorityV3", "struct MTLSPeerAuthorityV3",
		"constant SubmitPathV3 type=<inferred> value=\"/internal/v3/witness-dispatch/submit\"",
		"constant MaximumRequestV3 type=<inferred> value=512<<10",
		"constant MaximumPeerIDV3 type=<inferred> value=128",
		"constant MaximumPrincipalV3 type=<inferred> value=128",
		"constant MaximumClientRootsV3 type=<inferred> value=16",
		"constant MaximumClientRootBytesV3 type=<inferred> value=256<<10",
		"constant MaximumPeerBindingsV3 type=<inferred> value=256",
		"constant BrokerHTTPProtocolV3 type=<inferred> value=\"http/1.1\"",
		"variable ErrHTTPInvariantV3 type=<inferred> value=errors.New(\"witness HSM broker HTTP invariant\")",
	}
}

func hsmBrokerServerSurfaceV3() []string {
	return []string{
		"function NewV3 func(*broker.BrokerV3,*brokerhttp.MTLSPeerAuthorityV3,ServerIdentityLeaseV3)(*ServerV3,error)",
		"method *ServerV3.Serve func(net.Listener)error", "method *ServerV3.ShutdownV3 func(context.Context)error",
		"method *ServerV3.Close func()error", "type ServerIdentityLeaseV3", "interface-type ServerIdentityLeaseV3",
		"interface ServerIdentityLeaseV3.CertificateV3 func()(tls.Certificate,error)",
		"interface ServerIdentityLeaseV3.Close func()error", "type ServerV3", "struct ServerV3",
		"constant ReadHeaderTimeoutV3 type=<inferred> value=3*time.Second",
		"constant ReadTimeoutV3 type=<inferred> value=5*time.Second",
		"constant WriteTimeoutV3 type=<inferred> value=85*time.Second",
		"constant IdleTimeoutV3 type=<inferred> value=5*time.Second",
		"constant ShutdownBudgetV3 type=<inferred> value=90*time.Second",
		"constant MaximumHeaderBytesV3 type=<inferred> value=16<<10",
		"constant MaximumServerChainV3 type=<inferred> value=8",
		"constant MaximumServerCertsV3 type=<inferred> value=256<<10",
		"variable ErrServerInvariantV3 type=<inferred> value=errors.New(\"witness HSM broker server invariant\")",
	}
}
