package lexer

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// amplifyingJoins returns n static joins of 256 empty strings by a 4 KiB
// separator: each folds into about 1 MiB from 5 KB of source.
func amplifyingJoins(n int) []byte {
	join := "[" + strings.Repeat(`"",`, 255) + `""].join("` + strings.Repeat("x", 4096) + `");` + "\n"
	return []byte(strings.Repeat(join, n))
}

func TestFoldBudgetRefusesJoinAmplification(t *testing.T) {
	t.Parallel()
	src := amplifyingJoins(64)
	toks, err := ExtractTokensWithBudget("join.js", src, NewFoldBudget(len(src)))
	if !errors.Is(err, ErrFoldLimit) {
		t.Fatalf("64 MiB of joins from %d bytes: want ErrFoldLimit, got %v", len(src), err)
	}
	if toks != nil {
		t.Fatalf("refused file still returned %d tokens", len(toks))
	}

	// The same joins within the budget fold as before.
	src = amplifyingJoins(1)
	toks, err = ExtractTokensWithBudget("join.js", src, NewFoldBudget(len(src)))
	if err != nil {
		t.Fatalf("one join: %v", err)
	}
	if !reflect.DeepEqual(toks, ExtractTokens("join.js", src)) {
		t.Fatal("budgeted folding differs from unbounded folding")
	}
}

func TestFoldBudgetKeepsOrdinaryFolds(t *testing.T) {
	t.Parallel()
	for _, src := range []string{
		`require("child_" + "process").exec("id")`,
		`const m = ["s","s","e","c","o","r","p","_","d","l","i","h","c"].reverse().join(""); require(m)`,
		`globalThis[["e","v","a","l"].join("")]("1")`,
		`x = "a" + "b" + "c" + y + "d" + "e"; z = ["a", "b"]["join"]("-")`,
		"const s = `tpl` + 'q' + \"dq\";",
	} {
		want := ExtractTokens("ok.js", []byte(src))
		got, err := ExtractTokensWithBudget("ok.js", []byte(src), NewFoldBudget(len(src)))
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: budgeted tokens differ:\n got %+v\nwant %+v", src, got, want)
		}
	}
}

// TestFoldBudgetChargesEachFold pins the accounting: each fold costs the
// bytes of the Value and Raw it builds.
func TestFoldBudgetChargesEachFold(t *testing.T) {
	t.Parallel()
	src := []byte(`x = ["a", "b"].join("-"); y = "child_" + "process";`)
	// The join builds "a-b" and "[...)" (8 bytes), the concatenation builds
	// "child_process" and `"child_"..."process"` (33 bytes).
	const need = 8 + 33
	if _, err := ExtractTokensWithBudget("fold.js", src, &FoldBudget{size: need, left: need}); err != nil {
		t.Fatalf("budget of exactly %d bytes: %v", need, err)
	}
	if _, err := ExtractTokensWithBudget("fold.js", src, &FoldBudget{size: need - 1, left: need - 1}); !errors.Is(err, ErrFoldLimit) {
		t.Fatalf("budget of %d bytes: want ErrFoldLimit, got %v", need-1, err)
	}
}

func TestFoldBudgetSubChargesItsParent(t *testing.T) {
	t.Parallel()
	pkg := NewFoldBudget(0) // 1 MiB
	a, b := pkg.Sub(0), pkg.Sub(0)
	if err := a.Take(600 << 10); err != nil {
		t.Fatalf("first file: %v", err)
	}
	// b alone has room, but the package budget does not.
	if err := b.Take(600 << 10); !errors.Is(err, ErrFoldLimit) {
		t.Fatalf("second file over the package budget: want ErrFoldLimit, got %v", err)
	}
	if err := b.Take(400 << 10); err != nil {
		t.Fatalf("second file within both budgets: %v", err)
	}
	if err := a.Take(1 << 20); !errors.Is(err, ErrFoldLimit) {
		t.Fatalf("file over its own budget: want ErrFoldLimit, got %v", err)
	}
	var unlimited *FoldBudget
	if err := unlimited.Take(1 << 40); err != nil {
		t.Fatalf("nil budget: %v", err)
	}
}
