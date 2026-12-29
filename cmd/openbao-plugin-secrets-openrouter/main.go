package main

import (
	"os"

	"github.com/hashicorp/go-hclog"
	"github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-openrouter"
	"github.com/openbao/openbao/api/v2"
	"github.com/openbao/openbao/sdk/v2/plugin"
)

func main() {
	logger := hclog.New(&hclog.LoggerOptions{})
	apiClientMeta := &api.PluginAPIClientMeta{}
	flags := apiClientMeta.FlagSet()
	if len(os.Args) == 0 {
		logger.Error("process arguments are unavailable")
		os.Exit(2)
	}
	if err := flags.Parse(os.Args[1:]); err != nil {
		logger.Error("parse plugin flags", "error", err)
		os.Exit(2)
	}

	if err := plugin.ServeMultiplex(&plugin.ServeOpts{
		BackendFactoryFunc: openrouter.Factory,
		TLSProviderFunc:    api.VaultPluginTLSProvider(apiClientMeta.GetTLSConfig()),
	}); err != nil {
		logger.Error("plugin shutting down", "error", err)
		os.Exit(1)
	}
}
