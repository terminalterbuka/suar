package network

import "testing"

func TestParseUFWStatus(t *testing.T) {
	active := `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
443/tcp                    ALLOW IN    Anywhere
`
	info := ParseUFWStatus(active, false)
	if info.Capability != CapabilityAvailable || info.Status != FirewallStatusActive || info.DefaultIncoming != "deny" || info.RuleCount != 2 {
		t.Fatalf("unexpected active ufw: %+v", info)
	}

	inactive := ParseUFWStatus("Status: inactive\n", false)
	if info := inactive; info.Capability != CapabilityAvailable || info.Status != FirewallStatusInactive {
		t.Fatalf("unexpected inactive ufw: %+v", info)
	}

	denied := ParseUFWStatus("ERROR: You need to be root to run this script", true)
	if denied.Capability != CapabilityPermissionDenied || denied.Status != FirewallStatusPermissionDenied {
		t.Fatalf("unexpected denied ufw: %+v", denied)
	}

	erred := ParseUFWStatus("unexpected error", true)
	if erred.Capability != CapabilityError || erred.Status != FirewallStatusError {
		t.Fatalf("unexpected error ufw: %+v", erred)
	}
}

func TestParseFirewalldStatus(t *testing.T) {
	listAll := `public (active)
  target: default
  services: ssh dhcpv6-client https
  ports: 8080/tcp 9090/tcp
  rich rules:
    rule family="ipv4" source address="10.0.0.0/8" accept
`
	info := ParseFirewalldStatus("running\n", listAll, false)
	if info.Capability != CapabilityAvailable || info.Status != FirewallStatusActive || info.DefaultIncoming != "default" || info.RuleCount != 6 {
		t.Fatalf("unexpected running firewalld: %+v", info)
	}

	inactive := ParseFirewalldStatus("not running\n", "", false)
	if inactive.Status != FirewallStatusInactive {
		t.Fatalf("unexpected not running firewalld: %+v", inactive)
	}

	denied := ParseFirewalldStatus("", "Authorization failed: permission denied", true)
	if denied.Capability != CapabilityPermissionDenied {
		t.Fatalf("unexpected denied firewalld: %+v", denied)
	}
}

func TestParseNftablesStatus(t *testing.T) {
	ruleset := `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		tcp dport 22 accept
	}
}`
	info := ParseNftablesStatus("active\n", ruleset, false)
	if info.Capability != CapabilityAvailable || info.Status != FirewallStatusActive || info.DefaultIncoming != "drop" || info.RuleCount != 2 {
		t.Fatalf("unexpected active nftables: %+v", info)
	}

	empty := ParseNftablesStatus("inactive\n", "", false)
	if empty.Capability != CapabilityAvailable || empty.Status != FirewallStatusInactive {
		t.Fatalf("unexpected empty nftables: %+v", empty)
	}

	denied := ParseNftablesStatus("", "Error: Operation not permitted", true)
	if denied.Capability != CapabilityPermissionDenied {
		t.Fatalf("unexpected denied nftables: %+v", denied)
	}
}

func TestParseIptablesStatus(t *testing.T) {
	active := `-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
`
	info := ParseIptablesStatus(active, false)
	if info.Capability != CapabilityAvailable || info.Status != FirewallStatusActive || info.DefaultIncoming != "drop" || info.RuleCount != 2 {
		t.Fatalf("unexpected active iptables: %+v", info)
	}

	inactive := ParseIptablesStatus("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n", false)
	if inactive.Capability != CapabilityAvailable || inactive.Status != FirewallStatusInactive || inactive.RuleCount != 0 {
		t.Fatalf("unexpected inactive iptables: %+v", inactive)
	}

	denied := ParseIptablesStatus("iptables v1.8.9: can't initialize iptables table: Permission denied", true)
	if denied.Capability != CapabilityPermissionDenied {
		t.Fatalf("unexpected denied iptables: %+v", denied)
	}

	erred := ParseIptablesStatus("", true)
	if erred.Capability != CapabilityError || erred.Status != FirewallStatusError {
		t.Fatalf("unexpected error iptables: %+v", erred)
	}
}
