package asnmap

import (
	"github.com/projectdiscovery/retryabledns"
)

var resolvers = []string{"8.8.8.8:53", "8.8.4.4:53"}
var max_retries = 2

func ResolveDomain(domain string, customresolvers ...string) ([]string, error) {
	// it requires a list of resolvers
	if len(customresolvers) == 0 {
		customresolvers = resolvers
	}
	dnsClient, _ := retryabledns.New(customresolvers, max_retries)
	var list []string

	// A and AAAA are looked up independently: a failure of one must not
	// discard the records of the other. Fail only when both lookups fail.
	ips, errA := dnsClient.A(domain)
	if errA == nil {
		list = append(list, ips.A...)
	}
	ipA4, errAAAA := dnsClient.AAAA(domain)
	if errAAAA == nil {
		list = append(list, ipA4.AAAA...)
	}
	if errA != nil && errAAAA != nil {
		return nil, errA
	}
	return list, nil
}
