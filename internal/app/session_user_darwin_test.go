//go:build darwin

package app

import (
	"testing"

	"k8c.io/agent-sandbox/internal/initd"
)

// The session uid gets a passwd entry even when the host's short name is
// not a valid guest user name (spec 12.3): the name is made valid instead of
// the entry being dropped. Only when no entry can be built is it skipped,
// and then the reason is reported, not swallowed.
func TestSessionUser(t *testing.T) {
	for _, tc := range []struct {
		name, user string
		gid        int
		home       string
		want       initd.SessionUser
		wantErr    bool
	}{
		{name: "plain", user: "alice", gid: 20, home: "/Users/alice",
			want: initd.SessionUser{Name: "alice", GID: 20, Home: "/Users/alice"}},
		{name: "directory account", user: "first.last@corp.example", gid: 20, home: "/Users/first.last",
			want: initd.SessionUser{Name: "first.last_corp.example", GID: 20, Home: "/Users/first.last"}},
		{name: "space and leading dash", user: "-bob smith", gid: 20, home: "/Users/bob",
			want: initd.SessionUser{Name: "_bob_smith", GID: 20, Home: "/Users/bob"}},
		{name: "too long", user: "abcdefghijklmnopqrstuvwxyz0123456789", gid: 20, home: "/Users/a",
			want: initd.SessionUser{Name: "abcdefghijklmnopqrstuvwxyz012345", GID: 20, Home: "/Users/a"}},
		{name: "no name", user: "", gid: 20, home: "/Users/a",
			want: initd.SessionUser{Name: "user", GID: 20, Home: "/Users/a"}},
		{name: "home with colon", user: "alice", gid: 20, home: "/Users/a:b", wantErr: true},
		{name: "root gid", user: "alice", gid: 0, home: "/Users/alice", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := sessionUser(tc.user, tc.gid, tc.home)
			if tc.wantErr {
				if err == nil || got != (initd.SessionUser{}) {
					t.Errorf("sessionUser = %+v, %v; want no entry and an error", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("sessionUser = %+v, %v; want %+v", got, err, tc.want)
			}
			if err := got.Validate(); err != nil {
				t.Errorf("result does not validate: %v", err)
			}
		})
	}
}
