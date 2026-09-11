// Package pb holds the generated protobuf/gRPC types for the S0<->S1 seam.
// It is the single serialization schema used by both the grpc and shared_memory
// carriers. Regenerate with `go generate ./proto`.
package pb

//go:generate protoc --go_out=. --go_opt=paths=source_relative --go-grpc_out=. --go-grpc_opt=paths=source_relative s1.proto
