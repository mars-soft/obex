package connectors

import (
	"context"
	"fmt"
	"testing"
)

func TestClassifyErrorNoFalseAuthPositives(t *testing.T) {
	cases := []struct {
		err  error
		want ErrorKind
	}{
		{fmt.Errorf("unexpected token in JSON at offset 12"), ErrPermanent},
		{fmt.Errorf("certificate expired on 2025-01-01"), ErrPermanent},
		{fmt.Errorf("obex: github connector requires metadata.stagedPubPath"), ErrPermanent},
		{fmt.Errorf("obex: cloudflare api status 429"), ErrRateLimited},
		{fmt.Errorf("obex: neon api status 503"), ErrTransient},
		{fmt.Errorf("obex: cloudflare api status 401"), ErrAuthRequired},
		{fmt.Errorf("gh: not logged in to any GitHub hosts"), ErrAuthRequired},
		{context.Canceled, ErrCancelled},
	}
	for _, tc := range cases {
		got, _ := ClassifyError("test", tc.err)
		if got != tc.want {
			t.Errorf("ClassifyError(%q) = %q, want %q", tc.err.Error(), got, tc.want)
		}
	}
}
