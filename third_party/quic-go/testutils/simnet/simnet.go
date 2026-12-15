package simnet

import (
	"errors"
	"fmt"
	"net"
	"time"
)

type Simnet struct {
	Router Router

	links []*SimulatedLink
}

type NodeBiDiLinkSettings struct {
	Downlink LinkSettings
	Uplink LinkSettings

	Latency time.Duration

	LatencyFunc func(Packet) time.Duration
}

func (n *Simnet) Start() error {
	for _, link := range n.links {
		link.Start()
	}
	return nil
}

func (n *Simnet) Close() error {
	var errs error
	for _, link := range n.links {
		err := link.Close()
		if err != nil {
			errs = errors.Join(errs, err)
		}
	}
	if errs != nil {
		return fmt.Errorf("failed to close some links: %w", errs)
	}
	return nil
}

func (n *Simnet) NewEndpoint(addr *net.UDPAddr, linkSettings NodeBiDiLinkSettings) *SimConn {
	link := &SimulatedLink{
		DownlinkSettings: linkSettings.Downlink,
		UplinkSettings:   linkSettings.Uplink,
		Latency:          linkSettings.Latency,
		LatencyFunc:      linkSettings.LatencyFunc,
		UploadPacket:     n.Router,
	}
	c := NewBlockingSimConn(addr, link)

	n.links = append(n.links, link)
	n.Router.AddNode(addr, link)
	return c
}
