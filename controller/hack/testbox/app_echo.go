package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func startEchoAppServer() (shutdownFunc, error) {
	grpcListener, err := net.Listen("tcp", ":7070") //nolint:gosec // Testbox serves other pods.
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", ":9090") //nolint:gosec // Testbox serves other pods.
	if err != nil {
		grpcListener.Close()
		return nil, err
	}
	go serveTCPEcho(tcp)

	grpcServer := grpc.NewServer()
	// EchoRequest and EchoResponse each encode a string in field 1.
	grpcServer.RegisterService(&grpc.ServiceDesc{
		ServiceName: "proto.EchoTestService",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "Echo",
			Handler: func(_ any, _ context.Context, decode func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				msg := &wrapperspb.StringValue{}
				return msg, decode(msg)
			},
		}},
	}, nil)
	stopGRPC := serveGRPC("echo grpc", grpcListener, grpcServer)
	srv := &http.Server{Addr: ":80", Handler: http.HandlerFunc(echoHTTP), ReadHeaderTimeout: 10 * time.Second}
	stopHTTP := serveHTTP("echo http", srv, srv.ListenAndServe)
	stops := []shutdownFunc{stopGRPC, stopHTTP}
	const cert, key = "/tls/tls.crt", "/tls/tls.key"
	_, certErr := os.Stat(cert)
	_, keyErr := os.Stat(key)
	if certErr == nil && keyErr == nil {
		tlsSrv := &http.Server{Addr: ":443", Handler: srv.Handler, ReadHeaderTimeout: srv.ReadHeaderTimeout}
		stops = append(stops, serveHTTP("echo https", tlsSrv, func() error { return tlsSrv.ListenAndServeTLS(cert, key) }))
	}

	return func(ctx context.Context) error {
		err := tcp.Close()
		for _, stop := range stops {
			err = errors.Join(err, stop(ctx))
		}
		return err
	}, nil
}

func echoHTTP(w http.ResponseWriter, r *http.Request) {
	hostname, _ := os.Hostname()
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	//nolint:gosec // Echo request data verbatim as plain text.
	fmt.Fprintf(w, "Host=%s\nHostname=%s\nMethod=%s\nURL=%s\n", r.Host, hostname, r.Method, r.RequestURI)
	for name, values := range r.Header {
		for _, value := range values {
			fmt.Fprintf(w, "RequestHeader=%s:%s\n", name, value)
		}
	}
}

func serveTCPEcho(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Printf("tcp echo: %v", err)
			}
			return
		}
		go func() {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}()
	}
}
