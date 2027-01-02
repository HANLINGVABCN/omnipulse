//go:build windows

package master

import "context"

func (s *Server) ResolveAdminSocketPath() string {
	return ""
}

func (s *Server) startAdminUnixSocket(ctx context.Context) func() {
	return func() {}
}
