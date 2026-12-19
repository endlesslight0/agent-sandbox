package app

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"k8c.io/agent-sandbox/internal/pkghosts"
	"k8c.io/agent-sandbox/internal/proxy"
)

// offerDeclaredHosts lists the hosts the project declares that allowlist
// mode would not reach yet (allowed holds what it allows) and, in a terminal,
// asks once whether to allow them. It returns the hosts to add to
// allow_domains. Shared hosts are never offered: they are listed with why.
func offerDeclaredHosts(found []pkghosts.Host, allowed []string, interactive bool, confirm func(string, bool) (bool, error), out io.Writer) ([]string, error) {
	offer, shared := unallowedHosts(found, allowed)
	if len(shared) > 0 {
		fmt.Fprintln(out, "This project also names shared hosts, where anyone can host or upload, so allowing one would let")
		fmt.Fprintln(out, "the agent send data out; they are not added (add one to allow_domains yourself if you must):")
		listHosts(out, shared)
	}
	if len(offer) == 0 {
		return nil, nil
	}
	fmt.Fprintln(out, "This project fetches code or packages from:")
	listHosts(out, offer)
	if !interactive {
		fmt.Fprintln(out, "Not added (no terminal to ask): if you use allowlist mode, add them to allow_domains in .agent-sandbox/config.toml.")
		return nil, nil
	}
	ok, err := confirm("Allow them in allowlist mode (allow_domains)?", true)
	if err != nil || !ok {
		return nil, err
	}
	names := make([]string, len(offer))
	for i, h := range offer {
		names[i] = h.Name
	}
	return names, nil
}

// unallowedHosts splits the found hosts that allowed (allow_domains
// entries) does not reach into dedicated and shared ones.
func unallowedHosts(found []pkghosts.Host, allowed []string) (dedicated, shared []pkghosts.Host) {
	policy := proxy.Policy{Domains: allowed}
	for _, h := range found {
		switch {
		case policy.Allowed(h.Name):
		case h.Shared:
			shared = append(shared, h)
		default:
			dedicated = append(dedicated, h)
		}
	}
	return dedicated, shared
}

func listHosts(out io.Writer, hs []pkghosts.Host) {
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	for _, h := range hs {
		fmt.Fprintf(tw, "  %s\t%s\n", h.Name, strings.Join(h.Sources, ", "))
	}
	_ = tw.Flush()
}
