//go:build !with_gvisor || no_netbird

package outbound

import "errors"

type NetBird struct {
	*Base
}

type NetBirdOption struct {
	BasicOption
	Name string `proxy:"name"`
}

func NewNetBird(option NetBirdOption) (*NetBird, error) {
	return nil, errors.New("netbird support is disabled by \"no_netbird\" build tag or not include \"with_gvisor\" build tag")
}
