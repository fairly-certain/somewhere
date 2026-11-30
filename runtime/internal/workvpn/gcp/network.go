package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

type network struct {
	Name        string `json:"name"`
	ID          string `json:"id"`
	Description string `json:"description"`
	AutoCreate  bool   `json:"autoCreateSubnetworks"`
}

type subnet struct {
	Name        string `json:"name"`
	ID          string `json:"id"`
	Description string `json:"description"`
	Network     string `json:"network"`
	Region      string `json:"region"`
	CIDR        string `json:"ipCidrRange"`
}

type firewallRule struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Network      string   `json:"network"`
	Direction    string   `json:"direction"`
	Priority     int      `json:"priority"`
	Disabled     bool     `json:"disabled"`
	SourceRanges []string `json:"sourceRanges"`
	TargetTags   []string `json:"targetTags"`
	Allowed      []struct {
		Protocol string   `json:"IPProtocol"`
		Ports    []string `json:"ports"`
	} `json:"allowed"`
	Denied []struct {
		Protocol string `json:"IPProtocol"`
	} `json:"denied"`
}

func (s *Service) ensureNetwork(ctx context.Context) error {
	data, err := s.run(ctx, "compute", "networks", "list")
	if err != nil {
		return err
	}
	var networks []network
	if err := json.Unmarshal(data, &networks); err != nil {
		return err
	}
	var found *network
	for _, n := range networks {
		if n.Name == s.Config.Network {
			found = &n
		}
	}
	if found == nil {
		if _, err := s.run(ctx, "compute", "networks", "create", s.Config.Network, "--subnet-mode=custom", "--bgp-routing-mode=regional", "--description="+ownership); err != nil {
			return err
		}
		return s.ensureNetwork(ctx)
	}
	if found.Description != ownership || found.AutoCreate {
		return errors.New("gateway network exists with unexpected ownership or automatic subnets")
	}
	if s.Config.NetworkID != "" && s.Config.NetworkID != found.ID {
		return errors.New("gateway network identity changed")
	}
	s.Config.NetworkID = found.ID
	data, err = s.run(ctx, "compute", "networks", "subnets", "list")
	if err != nil {
		return err
	}
	var subnets []subnet
	if err := json.Unmarshal(data, &subnets); err != nil {
		return err
	}
	var selected *subnet
	for _, sub := range subnets {
		if sub.Name == s.Config.Subnet {
			if selected != nil {
				return errors.New("multiple gateway subnet names found")
			}
			selected = &sub
		}
	}
	if selected == nil {
		if _, err := s.run(ctx, "compute", "networks", "subnets", "create", s.Config.Subnet, "--network="+s.Config.Network, "--region="+region(s.Config.Zone), "--range="+s.Config.SubnetCIDR, "--description="+ownership); err != nil {
			return err
		}
		return s.ensureNetwork(ctx)
	}
	if selected.Description != ownership || base(selected.Network) != s.Config.Network || base(selected.Region) != region(s.Config.Zone) || selected.CIDR != s.Config.SubnetCIDR {
		return errors.New("gateway subnet differs from its recorded network or range")
	}
	if s.Config.SubnetID != "" && s.Config.SubnetID != selected.ID {
		return errors.New("gateway subnet identity changed")
	}
	s.Config.SubnetID = selected.ID
	if err := s.ensureFirewall(ctx); err != nil {
		return err
	}
	return s.save()
}

func (s *Service) firewall(ctx context.Context) ([]firewallRule, error) {
	data, err := s.run(ctx, "compute", "firewall-rules", "list")
	if err != nil {
		return nil, err
	}
	var rules []firewallRule
	err = json.Unmarshal(data, &rules)
	return rules, err
}

func (s *Service) ensureFirewall(ctx context.Context) error {
	rules, err := s.firewall(ctx)
	if err != nil {
		return err
	}
	name := s.Config.Instance + "-deny-ingress"
	found := false
	for _, rule := range rules {
		if rule.Name == name {
			found = true
			if rule.Description != ownership || base(rule.Network) != s.Config.Network || rule.Disabled || rule.Direction != "INGRESS" || rule.Priority != 1000 || len(rule.SourceRanges) != 1 || rule.SourceRanges[0] != "0.0.0.0/0" || len(rule.TargetTags) != 1 || rule.TargetTags[0] != s.Config.Instance || len(rule.Denied) != 1 || rule.Denied[0].Protocol != "all" {
				return errors.New("gateway ingress denial rule differs from the required policy")
			}
		}
		if base(rule.Network) == s.Config.Network && !rule.Disabled && rule.Direction == "INGRESS" && len(rule.Allowed) > 0 {
			// A private bootstrap rule is allowed only while the explicit bootstrap command owns it.
			return fmt.Errorf("unexpected ingress allowance %s on the gateway network; close bootstrap access or review policy", rule.Name)
		}
	}
	if !found {
		_, err := s.run(ctx, "compute", "firewall-rules", "create", name, "--network="+s.Config.Network, "--direction=INGRESS", "--priority=1000", "--action=DENY", "--rules=all", "--source-ranges=0.0.0.0/0", "--target-tags="+s.Config.Instance, "--description="+ownership)
		return err
	}
	return nil
}
