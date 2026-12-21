package service

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/database64128/shadowsocks-go"
	"github.com/database64128/shadowsocks-go/api/ssm"
	"github.com/database64128/shadowsocks-go/clientgroup"
	"github.com/database64128/shadowsocks-go/conn"
	"github.com/database64128/shadowsocks-go/cred"
	"github.com/database64128/shadowsocks-go/dns"
	"github.com/database64128/shadowsocks-go/domainset"
	"github.com/database64128/shadowsocks-go/jsoncfg"
	"github.com/database64128/shadowsocks-go/netio"
	"github.com/database64128/shadowsocks-go/prefixset"
	"github.com/database64128/shadowsocks-go/router"
	"github.com/database64128/shadowsocks-go/stats"
	"github.com/database64128/shadowsocks-go/tlscerts"
	"github.com/database64128/shadowsocks-go/tslog"
	"github.com/database64128/shadowsocks-go/zerocopy"
)

// Config is the main configuration structure.
type Config struct {
	// Servers is the list of server configurations.
	Servers []ServerConfig `json:"servers,omitzero"`

	// Clients is the list of client configurations.
	Clients []ClientConfig `json:"clients,omitzero"`

	// ClientGroups is the list of client group configurations.
	ClientGroups []clientgroup.Config `json:"clientGroups,omitzero"`

	// DNS is the list of DNS resolver configurations.
	DNS []dns.ResolverConfig `json:"dns,omitzero"`

	// DomainSets is the list of domain sets.
	DomainSets []domainset.Config `json:"domainSets,omitzero"`

	// PrefixSets is the list of prefix sets.
	PrefixSets []prefixset.Config `json:"prefixSets,omitzero"`

	// Router is the configuration for the router.
	Router router.Config `json:"router,omitzero"`

	// API is the configuration for the HTTP API.
	API APIConfig `json:"api,omitzero"`

	// Log is the configuration for the logger.
	Log tslog.Config `json:"log,omitzero"`

	// TLSCerts is deprecated; use TLS instead.
	TLSCerts tlscerts.Config `json:"certs,omitzero"`

	// TLS is the configuration for TLS (Transport Layer Security).
	TLS TLSConfig `json:"tls,omitzero"`
}

// ConfigMergeState keeps track of the merged state across multiple [Config] instances.
type ConfigMergeState struct {
	servers        []ServerConfig
	clients        []ClientConfig
	clientGroups   []clientgroup.Config
	dns            []dns.ResolverConfig
	domainSets     []domainset.Config
	prefixSets     []prefixset.Config
	router         router.ConfigMergeState
	legacyTLSCerts tlscerts.ConfigMergeState
	tlsCerts       tlscerts.ConfigMergeState
	tlsServers     []TLSServerConfig
}

// Update adds cfg to the merged state and prepares cfg for the next unmarshaling operation.
func (s *ConfigMergeState) Update(cfg *Config) {
	if len(cfg.Servers) > 0 {
		if len(s.servers) > 0 {
			s.servers = append(s.servers, cfg.Servers...)
		} else {
			s.servers = cfg.Servers
		}
		cfg.Servers = s.servers[len(s.servers):]
	}

	if len(cfg.Clients) > 0 {
		if len(s.clients) > 0 {
			s.clients = append(s.clients, cfg.Clients...)
		} else {
			s.clients = cfg.Clients
		}
		cfg.Clients = s.clients[len(s.clients):]
	}

	if len(cfg.ClientGroups) > 0 {
		if len(s.clientGroups) > 0 {
			s.clientGroups = append(s.clientGroups, cfg.ClientGroups...)
		} else {
			s.clientGroups = cfg.ClientGroups
		}
		cfg.ClientGroups = s.clientGroups[len(s.clientGroups):]
	}

	if len(cfg.DNS) > 0 {
		if len(s.dns) > 0 {
			s.dns = append(s.dns, cfg.DNS...)
		} else {
			s.dns = cfg.DNS
		}
		cfg.DNS = s.dns[len(s.dns):]
	}

	if len(cfg.DomainSets) > 0 {
		if len(s.domainSets) > 0 {
			s.domainSets = append(s.domainSets, cfg.DomainSets...)
		} else {
			s.domainSets = cfg.DomainSets
		}
		cfg.DomainSets = s.domainSets[len(s.domainSets):]
	}

	if len(cfg.PrefixSets) > 0 {
		if len(s.prefixSets) > 0 {
			s.prefixSets = append(s.prefixSets, cfg.PrefixSets...)
		} else {
			s.prefixSets = cfg.PrefixSets
		}
		cfg.PrefixSets = s.prefixSets[len(s.prefixSets):]
	}

	s.router.Update(&cfg.Router)
	s.legacyTLSCerts.Update(&cfg.TLSCerts)
	s.tlsCerts.Update(&cfg.TLS.Config)

	if len(cfg.TLS.Servers) > 0 {
		if len(s.tlsServers) > 0 {
			s.tlsServers = append(s.tlsServers, cfg.TLS.Servers...)
		} else {
			s.tlsServers = cfg.TLS.Servers
		}
		cfg.TLS.Servers = s.tlsServers[len(s.tlsServers):]
	}
}

// Finalize applies the merged state to cfg.
func (s *ConfigMergeState) Finalize(cfg *Config) {
	if len(s.servers) > 0 {
		if len(cfg.Servers) > 0 {
			cfg.Servers = append(s.servers, cfg.Servers...)
		} else {
			cfg.Servers = s.servers
		}
	}

	if len(s.clients) > 0 {
		if len(cfg.Clients) > 0 {
			cfg.Clients = append(s.clients, cfg.Clients...)
		} else {
			cfg.Clients = s.clients
		}
	}

	if len(s.clientGroups) > 0 {
		if len(cfg.ClientGroups) > 0 {
			cfg.ClientGroups = append(s.clientGroups, cfg.ClientGroups...)
		} else {
			cfg.ClientGroups = s.clientGroups
		}
	}

	if len(s.dns) > 0 {
		if len(cfg.DNS) > 0 {
			cfg.DNS = append(s.dns, cfg.DNS...)
		} else {
			cfg.DNS = s.dns
		}
	}

	if len(s.domainSets) > 0 {
		if len(cfg.DomainSets) > 0 {
			cfg.DomainSets = append(s.domainSets, cfg.DomainSets...)
		} else {
			cfg.DomainSets = s.domainSets
		}
	}

	if len(s.prefixSets) > 0 {
		if len(cfg.PrefixSets) > 0 {
			cfg.PrefixSets = append(s.prefixSets, cfg.PrefixSets...)
		} else {
			cfg.PrefixSets = s.prefixSets
		}
	}

	s.router.Finalize(&cfg.Router)
	s.legacyTLSCerts.Finalize(&cfg.TLSCerts)
	s.tlsCerts.Finalize(&cfg.TLS.Config)

	if len(s.tlsServers) > 0 {
		if len(cfg.TLS.Servers) > 0 {
			cfg.TLS.Servers = append(s.tlsServers, cfg.TLS.Servers...)
		} else {
			cfg.TLS.Servers = s.tlsServers
		}
	}
}

// Migrate migrates deprecated fields to their new equivalents
// and removes obsolete fields from the configuration.
func (cfg *Config) Migrate() {
	cfgTLSServerNameSet := make(map[string]struct{}, len(cfg.TLS.Servers))
	for _, cfgTLSServer := range cfg.TLS.Servers {
		cfgTLSServerNameSet[cfgTLSServer.Name] = struct{}{}
	}

	cfgServers := cfg.Servers
	for i := range cfgServers {
		sc := &cfgServers[i]

		if sc.EnableTCP {
			sc.TCPListeners = append(sc.TCPListeners, RelayTCPListenerConfig{
				Network:                   "tcp",
				Address:                   sc.Listen,
				Fwmark:                    sc.ListenerFwmark,
				TrafficClass:              sc.ListenerTrafficClass,
				FastOpen:                  sc.ListenerTFO,
				DisableInitialPayloadWait: sc.DisableInitialPayloadWait,
			})
		}

		if sc.EnableUDP {
			sc.UDPListeners = append(sc.UDPListeners, RelayUDPListenerConfig{
				Network:             "udp",
				Address:             sc.Listen,
				Fwmark:              sc.ListenerFwmark,
				TrafficClass:        sc.ListenerTrafficClass,
				BatchMode:           sc.UDPBatchMode,
				RelayBatchSize:      sc.UDPRelayBatchSize,
				ServerRecvBatchSize: sc.UDPServerRecvBatchSize,
				SendChannelCapacity: sc.UDPSendChannelCapacity,
				NATTimeout:          jsoncfg.Duration(time.Duration(sc.NatTimeoutSec) * time.Second),
			})
		}

		sc.Listen = ""
		sc.ListenerFwmark = 0
		sc.ListenerTrafficClass = 0

		sc.EnableTCP = false
		sc.ListenerTFO = false
		sc.DisableInitialPayloadWait = false

		sc.EnableUDP = false
		sc.NatTimeoutSec = 0
		sc.UDPBatchMode = ""
		sc.UDPRelayBatchSize = 0
		sc.UDPServerRecvBatchSize = 0
		sc.UDPSendChannelCapacity = 0

		if sc.HTTP.EnableTLS {
			name := migratedNameForLegacyTLSServerConfig(&sc.HTTP.LegacyTLSServerConfig, cfgTLSServerNameSet, "http")
			cfgTLSServerNameSet[name] = struct{}{}
			cfg.TLS.Servers = append(cfg.TLS.Servers, sc.HTTP.tlsServerConfig(name))
			tcpListeners := sc.TCPListeners
			for i := range tcpListeners {
				lnc := &tcpListeners[i]
				if lnc.TLSServer == "" {
					lnc.TLSServer = name
				}
			}
			unixListeners := sc.UnixListeners
			for i := range unixListeners {
				lnc := &unixListeners[i]
				if lnc.TLSServer == "" {
					lnc.TLSServer = name
				}
			}
			sc.HTTP.LegacyTLSServerConfig = LegacyTLSServerConfig{}
		}
	}

	cfgClients := cfg.Clients
	for i := range cfgClients {
		cc := &cfgClients[i]

		if cc.Network != "" {
			if cc.AddressFamilyPreference == netio.AddressFamilyPreferenceDefault {
				switch cc.Network {
				case "ip6":
					cc.AddressFamilyPreference = netio.AddressFamilyPreferenceIPv6Only
				case "ip4":
					cc.AddressFamilyPreference = netio.AddressFamilyPreferenceIPv4Only
				}
			}
			cc.Network = ""
		}
	}

	if len(cfg.Router.DomainSets) > 0 {
		if len(cfg.DomainSets) > 0 {
			cfg.DomainSets = append(cfg.DomainSets, cfg.Router.DomainSets...)
		} else {
			cfg.DomainSets = cfg.Router.DomainSets
		}
		cfg.Router.DomainSets = nil
	}

	if len(cfg.Router.PrefixSets) > 0 {
		if len(cfg.PrefixSets) > 0 {
			cfg.PrefixSets = append(cfg.PrefixSets, cfg.Router.PrefixSets...)
		} else {
			cfg.PrefixSets = cfg.Router.PrefixSets
		}
		cfg.Router.PrefixSets = nil
	}

	cfgAPIListeners := cfg.API.Listeners
	for i := range cfgAPIListeners {
		lnc := &cfgAPIListeners[i]
		if !lnc.EnableTLS {
			continue
		}
		if lnc.TLSServer != "" {
			lnc.LegacyTLSServerConfig = LegacyTLSServerConfig{}
			continue
		}

		name := migratedNameForLegacyTLSServerConfig(&lnc.LegacyTLSServerConfig, cfgTLSServerNameSet, "api")
		cfgTLSServerNameSet[name] = struct{}{}
		cfg.TLS.Servers = append(cfg.TLS.Servers, lnc.tlsServerConfig(name))
		lnc.TLSServer = name
		lnc.LegacyTLSServerConfig = LegacyTLSServerConfig{}
	}

	if len(cfg.TLSCerts.CertLists) > 0 {
		if len(cfg.TLS.CertLists) > 0 {
			cfg.TLS.CertLists = append(cfg.TLS.CertLists, cfg.TLSCerts.CertLists...)
		} else {
			cfg.TLS.CertLists = cfg.TLSCerts.CertLists
		}
		cfg.TLSCerts.CertLists = nil
	}

	if len(cfg.TLSCerts.X509CertPools) > 0 {
		if len(cfg.TLS.X509CertPools) > 0 {
			cfg.TLS.X509CertPools = append(cfg.TLS.X509CertPools, cfg.TLSCerts.X509CertPools...)
		} else {
			cfg.TLS.X509CertPools = cfg.TLSCerts.X509CertPools
		}
		cfg.TLSCerts.X509CertPools = nil
	}
}

func migratedNameForLegacyTLSServerConfig(cfg *LegacyTLSServerConfig, nameSet map[string]struct{}, prefix string) string {
	name := cfg.CertList
	if name != "" {
		if _, ok := nameSet[name]; !ok {
			return name
		}
	}

	if cfg.ClientCAs != "" {
		name += ":" + cfg.ClientCAs
		if _, ok := nameSet[name]; !ok {
			return name
		}
	}

	name = prefix + ":" + name
	if _, ok := nameSet[name]; !ok {
		return name
	}

	return name + ":" + rand.Text()
}

// NewManager returns a new service manager.
//
// Initialization order: clients -> DNS -> router -> servers
func (cfg *Config) NewManager(logger *tslog.Logger) (*Manager, error) {
	cfgServers := cfg.Servers
	if len(cfgServers) == 0 {
		return nil, errors.New("no services to start")
	}

	cfgClients := cfg.Clients
	if len(cfgClients) == 0 {
		cfgClients = []ClientConfig{
			{
				Name:                "direct",
				Protocol:            "direct",
				EnableTCP:           true,
				DialerTFO:           true,
				TCPFastOpenFallback: true,
				EnableUDP:           true,
				MTU:                 1500,
			},
		}
	}

	cfgDomainSets := cfg.DomainSets
	if len(cfg.Router.DomainSets) > 0 {
		if len(cfgDomainSets) > 0 {
			cfgDomainSets = append(cfgDomainSets, cfg.Router.DomainSets...)
		} else {
			cfgDomainSets = cfg.Router.DomainSets
		}
		logger.Warn("`router.domainSets` is obsolete and will be removed in a future release; run `config -format` to automatically migrate to top-level `domainSets`")
	}

	domainSetByName := make(map[string]domainset.DomainSet, len(cfgDomainSets))
	domainSetIndexByName := make(map[string]int, len(cfgDomainSets))

	for i, dsc := range cfgDomainSets {
		if dupIndex, ok := domainSetIndexByName[dsc.Name]; ok {
			return nil, fmt.Errorf("duplicate domain set name: %q (index %d and %d)", dsc.Name, dupIndex, i)
		}
		domainSetIndexByName[dsc.Name] = i

		domainSet, err := dsc.DomainSet()
		if err != nil {
			return nil, fmt.Errorf("failed to load domain set %q: %w", dsc.Name, err)
		}
		domainSetByName[dsc.Name] = domainSet
	}

	cfgPrefixSets := cfg.PrefixSets
	if len(cfg.Router.PrefixSets) > 0 {
		if len(cfgPrefixSets) > 0 {
			cfgPrefixSets = append(cfgPrefixSets, cfg.Router.PrefixSets...)
		} else {
			cfgPrefixSets = cfg.Router.PrefixSets
		}
		logger.Warn("`router.prefixSets` is obsolete and will be removed in a future release; run `config -format` to automatically migrate to top-level `prefixSets`")
	}

	prefixSetByName := make(map[string]prefixset.PrefixSetSource, len(cfgPrefixSets))
	prefixSetIndexByName := make(map[string]int, len(cfgPrefixSets))

	for i, psc := range cfgPrefixSets {
		if dupIndex, ok := prefixSetIndexByName[psc.Name]; ok {
			return nil, fmt.Errorf("duplicate prefix set name: %q (index %d and %d)", psc.Name, dupIndex, i)
		}
		prefixSetIndexByName[psc.Name] = i

		prefixSet, err := psc.LoadPrefixSet()
		if err != nil {
			return nil, fmt.Errorf("failed to load prefix set %q: %w", psc.Name, err)
		}
		prefixSetByName[psc.Name] = prefixSet
	}

	cfgTLSCertLists := cfg.TLS.CertLists
	if len(cfg.TLSCerts.CertLists) > 0 {
		if len(cfgTLSCertLists) > 0 {
			cfgTLSCertLists = append(cfgTLSCertLists, cfg.TLSCerts.CertLists...)
		} else {
			cfgTLSCertLists = cfg.TLSCerts.CertLists
		}
		logger.Warn("`certs.certLists` is obsolete and will be removed in a future release; run `config -format` to automatically migrate to `tls.certLists`")
	}

	cfgTLSX509CertPools := cfg.TLS.X509CertPools
	if len(cfg.TLSCerts.X509CertPools) > 0 {
		if len(cfgTLSX509CertPools) > 0 {
			cfgTLSX509CertPools = append(cfgTLSX509CertPools, cfg.TLSCerts.X509CertPools...)
		} else {
			cfgTLSX509CertPools = cfg.TLSCerts.X509CertPools
		}
		logger.Warn("`certs.x509CertPools` is obsolete and will be removed in a future release; run `config -format` to automatically migrate to `tls.x509CertPools`")
	}

	cfgTLSCerts := tlscerts.Config{
		CertLists:     cfgTLSCertLists,
		X509CertPools: cfgTLSX509CertPools,
	}
	tlsCertStore, err := cfgTLSCerts.NewStore()
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS certificate store: %w", err)
	}

	cfgTLSServers := cfg.TLS.Servers
	serverTLSConfigByName := make(map[string]*tls.Config, len(cfgTLSServers))
	serverTLSConfigIndexByName := make(map[string]int, len(cfgTLSServers))

	for i := range cfgTLSServers {
		cfgTLSServer := &cfgTLSServers[i]

		if dupIndex, ok := serverTLSConfigIndexByName[cfgTLSServer.Name]; ok {
			return nil, fmt.Errorf("duplicate TLS server config name: %q (index %d and %d)", cfgTLSServer.Name, dupIndex, i)
		}
		serverTLSConfigIndexByName[cfgTLSServer.Name] = i

		tlsConfig, err := cfgTLSServer.NewTLSConfig(tlsCertStore)
		if err != nil {
			return nil, fmt.Errorf("failed to create TLS server config %q: %w", cfgTLSServer.Name, err)
		}
		serverTLSConfigByName[cfgTLSServer.Name] = tlsConfig
	}

	tcpListenConfigCache := conn.NewTCPListenConfigCache()
	tcpDialerCache := conn.NewTCPDialerCache()
	udpSocketConfigCache := conn.NewUDPSocketConfigCache()
	unixDomainSocketConfigCache := conn.NewUnixDomainSocketConfigCache()

	clientIndexByName := make(map[string]int, len(cfgClients))
	tcpClientByName := make(map[string]netio.StreamClient, len(cfgClients))
	udpClientByName := make(map[string]zerocopy.UDPClient, len(cfgClients))

	for i := range cfgClients {
		clientConfig := &cfgClients[i]

		if dupIndex, ok := clientIndexByName[clientConfig.Name]; ok {
			return nil, fmt.Errorf("duplicate client name: %q (index %d and %d)", clientConfig.Name, dupIndex, i)
		}
		clientIndexByName[clientConfig.Name] = i

		if err := clientConfig.AddClient(tcpClientByName, udpClientByName, tcpDialerCache, udpSocketConfigCache, prefixSetByName, tlsCertStore, logger); err != nil {
			return nil, fmt.Errorf("failed to create client %q: %w", clientConfig.Name, err)
		}
	}

	var maxClientPackerHeadroom zerocopy.Headroom
	for _, udpClient := range udpClientByName {
		maxClientPackerHeadroom = zerocopy.MaxHeadroom(maxClientPackerHeadroom, udpClient.Info().PackerHeadroom)
	}

	cfgClientGroups := cfg.ClientGroups
	services := make([]shadowsocks.Service, 0, len(cfgClientGroups)+2+2*len(cfgServers))
	clientGroupIndexByName := make(map[string]int, len(cfgClientGroups))

	for i := range cfgClientGroups {
		clientGroupConfig := &cfgClientGroups[i]

		if dupIndex, ok := clientIndexByName[clientGroupConfig.Name]; ok {
			return nil, fmt.Errorf("client group %q (index %d) has the same name as a client (index %d)", clientGroupConfig.Name, i, dupIndex)
		}
		if dupIndex, ok := clientGroupIndexByName[clientGroupConfig.Name]; ok {
			return nil, fmt.Errorf("duplicate client group name: %q (index %d and %d)", clientGroupConfig.Name, dupIndex, i)
		}
		clientGroupIndexByName[clientGroupConfig.Name] = i

		if err := clientGroupConfig.AddClientGroup(logger, tcpClientByName, udpClientByName, func(ps shadowsocks.Service) {
			services = append(services, ps)
		}); err != nil {
			return nil, fmt.Errorf("failed to add client group %q: %w", clientGroupConfig.Name, err)
		}
	}

	cfgDNS := cfg.DNS
	resolvers := make([]dns.SimpleResolver, len(cfgDNS))
	resolverByName := make(map[string]dns.SimpleResolver, len(cfgDNS))

	for i := range cfgDNS {
		resolverConfig := &cfgDNS[i]

		if _, ok := resolverByName[resolverConfig.Name]; ok {
			return nil, fmt.Errorf("duplicate DNS resolver name: %q", resolverConfig.Name)
		}

		resolver, err := resolverConfig.NewSimpleResolver(tcpClientByName, udpClientByName, logger)
		if err != nil {
			return nil, fmt.Errorf("failed to create DNS resolver %q: %w", resolverConfig.Name, err)
		}

		resolvers[i] = resolver
		resolverByName[resolverConfig.Name] = resolver
	}

	serverIndexByName := make(map[string]int, len(cfgServers))

	for i := range cfgServers {
		serverConfig := &cfgServers[i]
		if dupIndex, ok := serverIndexByName[serverConfig.Name]; ok {
			return nil, fmt.Errorf("duplicate server name: %q (index %d and %d)", serverConfig.Name, dupIndex, i)
		}
		serverIndexByName[serverConfig.Name] = i
	}

	router, err := cfg.Router.Router(logger, resolvers, resolverByName, tcpClientByName, udpClientByName, serverIndexByName, domainSetByName, prefixSetByName)
	if err != nil {
		return nil, fmt.Errorf("failed to create router: %w", err)
	}

	credmgr := cred.NewManager(logger)

	var (
		serverByName map[string]ssm.Server
		serverNames  []string
		statsConfig  stats.Config
	)

	if cfg.API.Enabled {
		serverByName = make(map[string]ssm.Server, len(cfgServers))
		serverNames = make([]string, len(cfgServers))
		statsConfig.Enabled = true
	}

	for i := range cfgServers {
		serverConfig := &cfgServers[i]

		if err := serverConfig.Initialize(tlsCertStore, serverTLSConfigByName, tcpListenConfigCache, udpSocketConfigCache, unixDomainSocketConfigCache, statsConfig, router, logger, i); err != nil {
			return nil, fmt.Errorf("failed to initialize server %q: %w", serverConfig.Name, err)
		}

		if len(serverConfig.TCPListeners) > 0 || len(serverConfig.UnixListeners) > 0 {
			tcpRelay, err := serverConfig.TCPRelay()
			if err != nil {
				return nil, fmt.Errorf("failed to create TCP relay service for %q: %w", serverConfig.Name, err)
			}
			services = append(services, tcpRelay)
		}

		if len(serverConfig.UDPListeners) > 0 {
			udpRelay, err := serverConfig.UDPRelay(logger, maxClientPackerHeadroom)
			if err != nil {
				return nil, fmt.Errorf("failed to create UDP relay service for %q: %w", serverConfig.Name, err)
			}
			services = append(services, udpRelay)
		}

		if err = serverConfig.PostInit(credmgr, serverByName, serverNames); err != nil {
			return nil, fmt.Errorf("failed to post-initialize server %q: %w", serverConfig.Name, err)
		}
	}

	services = credmgr.AppendService(services)

	if cfg.API.Enabled {
		apiServer, err := cfg.API.NewServer(logger, tcpListenConfigCache, tlsCertStore, serverTLSConfigByName, serverByName, serverNames)
		if err != nil {
			return nil, fmt.Errorf("failed to create API server: %w", err)
		}
		services = append(services, apiServer)
	}

	m := &Manager{
		services: services,
		router:   router,
		logger:   logger,
	}
	m.notifyReload.Init(logger, credmgr, tlsCertStore)
	return m, nil
}

// Manager manages the services.
type Manager struct {
	notifyReload reloadNotifier
	services     []shadowsocks.Service
	router       *router.Router
	logger       *tslog.Logger
}

// Run starts all services. If any service fails to start, it stops all running services
// and returns false. On success, it blocks until the context is canceled, and then stops
// all services. It returns true if no errors were encountered.
func (m *Manager) Run(ctx context.Context) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	notifyStatus := newStatusNotifier(ctx)
	m.notifyReload.Start(notifyStatus)

	ok := true
	runningSvcs := make([]shadowsocks.Service, 0, len(m.services))

	for _, s := range m.services {
		if err := s.Start(ctx); err != nil {
			m.logger.Error("Failed to start service", s.SlogAttr(), tslog.Err(err))
			ok = false
			break
		}
		runningSvcs = append(runningSvcs, s)
	}

	var stopReason slog.Attr
	if ok {
		m.logger.Info("Ready", slog.Int("services", len(m.services)))
		notifyStatus.Ready()
		<-ctx.Done()
		stopReason = slog.Any("reason", context.Cause(ctx))
	} else {
		cancel()
		stopReason = slog.String("reason", "one or more services failed to start")
	}
	m.logger.Info("Stopping", stopReason)
	notifyStatus.Stopping()

	for _, s := range runningSvcs {
		if err := s.Stop(); err != nil {
			m.logger.Error("Failed to stop service", s.SlogAttr(), tslog.Err(err))
			ok = false
		}
	}

	m.notifyReload.Stop()
	notifyStatus.Close()
	return ok
}

// Close closes the manager.
func (m *Manager) Close() {
	if err := m.router.Close(); err != nil {
		m.logger.Error("Failed to close router", tslog.Err(err))
	}
}
