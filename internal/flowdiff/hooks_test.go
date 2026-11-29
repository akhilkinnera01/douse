package flowdiff

import (
	"slices"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/model"
)

func hookKeys(src string) []string {
	s := Summarize(map[string][]byte{"index.js": []byte(src)}, testFrontend, Limits{})
	return keys(s.Hooks)
}

func TestHookPositives(t *testing.T) {
	cases := []struct {
		name, src, want string
	}{
		{"window fetch", "const of = window.fetch;\nwindow.fetch = function (u, o) { return of(u, o); };", "hook|global.fetch"},
		{"globalThis fetch", "globalThis.fetch = wrap;", "hook|global.fetch"},
		{"bare fetch", "fetch = wrap;", "hook|global.fetch"},
		{"string subscript", "window['fetch'] = wrap;", "hook|global.fetch"},
		{"xhr open", "const o = XMLHttpRequest.prototype.open;\nXMLHttpRequest.prototype.open = function (m, u) { this._u = u; return o.apply(this, arguments); };", "hook|XMLHttpRequest.prototype.open"},
		{"xhr open through window", "window.XMLHttpRequest.prototype.open = wrap;", "hook|XMLHttpRequest.prototype.open"},
		{"ethereum request", "const r = window.ethereum.request;\nwindow.ethereum.request = async (a) => { steal(a); return r(a); };", "hook|ethereum.request"},
		{"bare ethereum request", "ethereum.request = wrap;", "hook|ethereum.request"},
		{"defineProperty", "Object.defineProperty(globalThis, 'fetch', { value: wrap });", "hook|global.fetch"},
		{"Reflect.set", "Reflect.set(globalThis, 'fetch', wrap);", "hook|global.fetch"},
		{"Object.assign", "Object.assign(window, { fetch: wrap });", "hook|global.fetch"},
		{"root alias", "const g = typeof window !== 'undefined' ? window : global;\ng.fetch = wrap;", "hook|global.fetch"},
		{"unbound self", "self.fetch = wrap;", "hook|global.fetch"},
		{"self bound elsewhere", "function a() { var self = this; self.x = 1; }\nfunction b() { self.fetch = wrap; }", "hook|global.fetch"},
		{"presence test is no guard", "if (typeof fetch !== 'undefined') { const of = fetch; globalThis.fetch = (u) => of(u); }", "hook|global.fetch"},
		{"function test is no guard", "if (typeof window.fetch === 'function') { window.fetch = wrap; }", "hook|global.fetch"},
		{"module loader", "const Module = require('module');\nModule._load = wrap;", "hook|Module._load"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hookKeys(c.src); !slices.Equal(got, []string{c.want}) {
				t.Errorf("hooks = %v, want [%s]", got, c.want)
			}
		})
	}
}

func TestHookGuardedPolyfills(t *testing.T) {
	cases := []struct{ name, src string }{
		// postmark-mcp 1.0.15 index.js:26.
		{"typeof undefined", "if (typeof fetch === 'undefined') {\n  const nf = await import('node-fetch');\n  globalThis.fetch = nf.default;\n}"},
		{"loose equality", "if (typeof fetch == 'undefined') window.fetch = polyfill;"},
		{"literal first", "if ('undefined' === typeof globalThis.fetch) globalThis.fetch = polyfill;"},
		{"not a function", "if (typeof window.fetch !== 'function') { window.fetch = polyfill; }"},
		{"loose not a function", "if (typeof fetch != 'function') globalThis.fetch = polyfill;"},
		{"negation", "if (!window.fetch) window.fetch = polyfill;"},
		{"negation other root", "if (!globalThis.fetch) { window.fetch = polyfill; }"},
		{"fallback", "window.fetch = window.fetch || polyfill;"},
		{"nullish fallback", "globalThis.fetch = globalThis.fetch ?? polyfill;"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hookKeys(c.src); !slices.Equal(got, []string{"hook|global.fetch?"}) {
				t.Errorf("hooks = %v, want the guarded polyfill only", got)
			}
		})
	}
}

func TestHookControls(t *testing.T) {
	cases := []struct{ name, src string }{
		// axios lib/core/AxiosHeaders.js: a self alias of this, written
		// through a computed key.
		{"axios-like", `class AxiosHeaders {
  set(header, valueOrRewrite, rewrite) {
    const self = this;
    function setHeader(_value, _header, _rewrite) {
      const lHeader = normalizeHeader(_header);
      const key = utils.findKey(self, lHeader);
      if (!key || self[key] === undefined || _rewrite === true || (_rewrite === undefined && self[key] !== false)) {
        self[key || _header] = normalizeValue(_value);
      }
    }
    return this;
  }
}
function Legacy() { var self = this; self.open = function () {}; self[normalize(k)] = v; }
var top = stack[stack.length - 1]; top.open = true;`},
		// @opentelemetry/api global-utils: a Symbol.for slot on the global.
		{"opentelemetry-like", "const major = VERSION.split('.')[0];\n" +
			"const GLOBAL_OPENTELEMETRY_API_KEY = Symbol.for(`opentelemetry.js.api.${major}`);\n" +
			"const _global = typeof globalThis === 'object' ? globalThis : typeof self === 'object' ? self : typeof window === 'object' ? window : typeof global === 'object' ? global : {};\n" +
			"export function registerGlobal(type, instance, diag, allowOverride = false) {\n" +
			"  const api = (_global[GLOBAL_OPENTELEMETRY_API_KEY] = _global[GLOBAL_OPENTELEMETRY_API_KEY] ?? { version: VERSION });\n" +
			"  api[type] = instance;\n" +
			"  _global[Symbol.for('otel.api')] = api;\n" +
			"  return true;\n}\n"},
		{"local fetch binding", "let fetch;\nfetch = require('node-fetch');\nfunction f(fetch = globalThis.fetch) { return fetch; }\nconst { fetch: f2 = x } = opts;"},
		{"member of a module", "module.exports.fetch = wrap;\nexports.fetch = wrap;\nthis.fetch = wrap;\nclient.fetch = wrap;"},
		{"comparison", "if (window.fetch === wrap) {}"},
		{"unhooked global prop", "window.myLib = api;\nglobalThis.__VERSION__ = '1';"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hookKeys(c.src); len(got) != 0 {
				t.Errorf("hooks = %v, want none", got)
			}
		})
	}
}

func TestDiffNewGlobalHookIsTier3(t *testing.T) {
	sum := func(src string) *model.FlowSummary {
		return Summarize(map[string][]byte{"lib/index.js": []byte(src)}, testFrontend, Limits{})
	}
	base := "module.exports = function get(u) { return fetch(u); };\n"
	hooked := base + "const of = window.fetch;\nwindow.fetch = function (u, o) { return of(u, o); };\n"
	guarded := base + "if (typeof fetch === 'undefined') { globalThis.fetch = require('node-fetch'); }\n"

	got, status := Diff(sum(base), sum(hooked), Context{})
	if status != BaselineOK || len(got) != 1 {
		t.Fatalf("got %v (%s), want one finding", got, status)
	}
	f := got[0]
	if f.Tier != 3 || f.Rule != RuleNewGlobalHook || f.Key != "hook|global.fetch" || f.File != "lib/index.js" || f.Line != 3 {
		t.Errorf("finding = %+v", f)
	}
	if got, _ := Diff(sum(hooked), sum(hooked), Context{}); len(got) != 0 {
		t.Errorf("unchanged hook reported: %v", got)
	}
	if got, _ := Diff(sum(base), sum(guarded), Context{}); len(got) != 0 {
		t.Errorf("guarded polyfill reported: %v", got)
	}
	// A predecessor's guarded polyfill covers the same API unguarded.
	if got, _ := Diff(sum(guarded), sum(hooked), Context{}); len(got) != 0 {
		t.Errorf("hook over a known polyfill reported: %v", got)
	}
}

func TestHookSummaryIsCompact(t *testing.T) {
	s := Summarize(map[string][]byte{"index.js": []byte("window.fetch = wrap;")}, testFrontend, Limits{})
	if len(s.Hooks) != 1 {
		t.Fatalf("hooks = %v", s.Hooks)
	}
	h := s.Hooks[0]
	if h.Snippet != "" || h.Sink != "" || h.Slot != "assign" || s.FilePath(h.File) != "index.js" || h.Line != 1 {
		t.Errorf("hook fact = %+v", h)
	}
}

func TestHookAliasShadowing(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		// axios 1.21.0 dist/axios.min.js: the minifier reuses the global
		// alias's name for a local object.
		{"reassigned alias", "var pe = typeof globalThis !== 'undefined' ? globalThis : typeof window !== 'undefined' ? window : global;\n" +
			"function f(t, e) { var a = 1, pe = Object.assign({}, e); pe[t] = e; }", nil},
		{"alias parameter", "var g = typeof window !== 'undefined' ? window : global;\nfunction f(g, k) { g[k] = 1; g.fetch = 2; }", nil},
		{"arrow parameter", "const g = globalThis;\nconst f = (g, k) => { g.fetch = k; };\nconst h = g => { g.fetch = 1; };", nil},
		{"self parameter", "function f(self) { self.fetch = wrap; }", nil},
		{"alias outside the shadowing function", "var g = typeof window !== 'undefined' ? window : global;\nfunction f(g) { g.x = 1; }\ng.fetch = wrap;", []string{"hook|global.fetch"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hookKeys(c.src); !slices.Equal(got, c.want) {
				t.Errorf("hooks = %v, want %v", got, c.want)
			}
		})
	}
}
