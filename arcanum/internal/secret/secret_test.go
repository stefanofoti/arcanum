package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestTokensNeverPrint(t *testing.T) {
	const v = "ya29.secret-value"
	rt, at := NewRefreshToken(v), NewAccessToken(v)
	var outs []string
	outs = append(outs, fmt.Sprint(rt, at), fmt.Sprintf("%v %+v %#v %s %q", rt, at, rt, at, rt))
	j, _ := json.Marshal(map[string]any{"r": rt, "a": at, "s": struct{ T RefreshToken }{rt}})
	outs = append(outs, string(j))
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "r", rt, "a", at)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "r", rt, "a", at)
	outs = append(outs, buf.String())
	for _, o := range outs {
		if strings.Contains(o, v) {
			t.Fatalf("token value leaked: %s", o)
		}
	}
	if rt.Reveal() != v || at.Reveal() != v {
		t.Fatal("Reveal must return the value")
	}
}
