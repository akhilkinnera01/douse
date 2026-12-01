package tarball

import "testing"

func TestModuleGraphIgnoresArchiveOrder(t *testing.T) {
	entries := []tarEntry{
		{name: "package/unrelated.txt", body: []byte("asset")},
		{name: "package/lib/extra.txt", body: []byte("module.exports=1")},
		{name: "package/lib/entry.dat", body: []byte("module.exports=require('./extra.txt')")},
		{name: "package/browser.asset", body: []byte("export default 1")},
		{name: "package/bin/tool.custom", body: []byte("console.log(1)")},
		{name: "package/package.json", body: []byte(`{"name":"fixture","version":"1.0.0","main":"./lib/entry.dat","exports":{"browser":"./browser.asset"},"bin":{"tool":"./bin/tool.custom"}}`)},
	}
	data := buildTarball(t, entries)
	res, err := InspectBytes(data, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lib/entry.dat", "lib/extra.txt", "browser.asset", "bin/tool.custom"} {
		if !res.ReachableFiles["package/"+name] {
			t.Errorf("missing reachable module %q", name)
		}
	}
	if _, ok := res.SourceFiles["package/unrelated.txt"]; ok {
		t.Fatal("unreferenced asset treated as source")
	}
	stats, err := ScanBytes(data, DefaultLimits())
	if err != nil || stats != res.Stats {
		t.Fatalf("scan and inspect disagree: %+v %v", stats, err)
	}
}

func TestDisabledManifestEntryPoint(t *testing.T) {
	archive := buildTarball(t, []tarEntry{
		{name: "package/package.json", body: []byte(`{"name":"fixture","version":"1.0.0","main":false,"module":null}`)},
	})
	inspect, scan := inspectAndScan(t, archive, DefaultLimits())
	if inspect != nil || scan != nil {
		t.Fatalf("inspect=%v scan=%v", inspect, scan)
	}
}
