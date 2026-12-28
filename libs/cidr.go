package asnmap

import (
	"fmt"
	"net"

	"github.com/projectdiscovery/mapcidr"
)

func GetCIDR(output []*Response) ([]*net.IPNet, error) {
	var cidrs []*net.IPNet
	for _, res := range output {
		first, last := net.ParseIP(res.FirstIp), net.ParseIP(res.LastIp)
		// Both endpoints unparsable is as invalid as one of them: the range used
		// to be accepted and turned into no CIDRs at all, so a record with a
		// malformed range was reported as an ASN that holds no addresses
		// instead of as the invalid record it is. A record that carries no
		// range at all is not malformed, and still answers an empty list.
		if (first == nil) != (last == nil) || (first == nil && (res.FirstIp != "" || res.LastIp != "")) {
			return nil, fmt.Errorf("invalid ip range %q - %q", res.FirstIp, res.LastIp)
		}
		// a range cannot span address families
		if first != nil && (first.To4() == nil) != (last.To4() == nil) {
			return nil, fmt.Errorf("ip range %q - %q mixes ipv4 and ipv6", res.FirstIp, res.LastIp)
		}
		cidr, err := mapcidr.GetCIDRFromIPRange(first, last)
		if err != nil {
			return nil, err
		}
		cidrs = append(cidrs, cidr...)
	}
	return cidrs, nil
}
