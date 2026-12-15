package hostfs

import (
	"errors"
	"testing"
)

func TestPathconfResultOnlyAcceptsZeroAndOne(t *testing.T) {
	for _, tc := range []struct {
		v    int
		err  error
		want bool
		ok   bool
	}{
		{1, nil, true, true},
		{0, nil, false, true},
		{-1, nil, false, false},
		{-1, errors.New("unsupported"), false, false},
		{2, nil, false, false},
	} {
		got, ok := pathconfResult(tc.v, tc.err)
		if got != tc.want || ok != tc.ok {
			t.Errorf("pathconfResult(%d, %v) = %v, %v; want %v, %v", tc.v, tc.err, got, ok, tc.want, tc.ok)
		}
	}
}
