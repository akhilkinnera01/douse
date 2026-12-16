package capability

import (
	"testing"

	"github.com/akhilkinnera01/douse/internal/model"
)

const fixedTagFixture = `
function typeForTag(bytes, offset) {
  const tags = ["RIFF", "FORM"];
  const chosenTag = String.fromCharCode(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]);
  if (tags.includes(chosenTag)) {
    return "application/example";
  }
  return null;
}
`

const octalBufferFixture = `
var makeBytes = Buffer.from || Buffer
module.exports = function decodeBytes (text) {
  var decoded = ''
  var pos = 0
  while (pos < text.length) {
    if (/[0-7]{3}/.test(text.substr(pos + 1, 3))) {
      decoded += String.fromCharCode(parseInt(text.substr(pos + 1, 3), 8))
      pos += 4
    } else {
      decoded += text[pos]
      pos++
    }
  }
  return makeBytes(decoded, 'binary')
}
`

func TestProvenStringDataConversionIsNotReflection(t *testing.T) {
	fp := BuildFingerprint("fixture", "1.0.0", "", nil, false, map[string][]byte{"index.js": []byte(fixedTagFixture)}, nil)
	if fp.Capabilities.HasAny(model.CapDynamicReflection | model.CapObfuscation) {
		t.Fatalf("ordinary internal tag comparison was scored as reflection or obfuscation: %+v", fp.Evidence)
	}
}

func TestExportedStringDataHelpersRemainConservative(t *testing.T) {
	// Both operations use ordinary data. Exporting either prevents the
	// analyzer from proving that the helper's use is local.
	for name, src := range map[string]string{
		"exported lookup":        fixedTagFixture + "\nmodule.exports = typeForTag;",
		"exported octal decoder": octalBufferFixture,
	} {
		t.Run(name, func(t *testing.T) {
			fp := BuildFingerprint("fixture", "1.0.0", "", nil, false, map[string][]byte{"index.js": []byte(src)}, nil)
			if !fp.Capabilities.Has(model.CapDynamicReflection | model.CapObfuscation) {
				t.Fatalf("exported helper did not retain its existing classification: %+v", fp.Evidence)
			}
		})
	}
}

func TestDataConversionUnprovenUseRemainsConservative(t *testing.T) {
	// Returning the constructed value is an ordinary formatting operation,
	// but it is not the fixed comparison whose outcome the analyzer proved.
	const formatting = `
function labelFromBytes(bytes, offset) {
  const tag = String.fromCharCode(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]);
  return tag;
}
`
	fp := BuildFingerprint("fixture", "1.0.0", "", nil, false, map[string][]byte{"index.js": []byte(formatting)}, nil)
	if !fp.Capabilities.Has(model.CapDynamicReflection | model.CapObfuscation) {
		t.Fatalf("unproven data use was treated as a verified fixed comparison: %+v", fp.Evidence)
	}
}

func TestProvenStringDataConversionPreservesIndependentCapability(t *testing.T) {
	// Reading a locale preference is harmless. The environment capability
	// must still be recorded, and the package-level guard must still apply.
	fp := BuildFingerprint("fixture", "1.0.0", "", nil, false, map[string][]byte{
		"index.js":  []byte(fixedTagFixture),
		"locale.js": []byte("exports.locale = process.env.LANG;"),
	}, nil)
	if !fp.Capabilities.Has(model.CapEnvAccess | model.CapDynamicReflection | model.CapObfuscation) {
		t.Fatalf("package-level evidence was not retained: %+v", fp.Evidence)
	}
}
