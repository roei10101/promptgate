# syntax=docker/dockerfile:1

# Build a static binary. The build stage runs on the build host's platform
# and cross-compiles, so multi-arch images do not need emulation.
FROM --platform=$BUILDPLATFORM golang:1.24 AS build
WORKDIR /src

COPY go.mod ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/promptgate ./cmd/promptgate

# distroless/static has no shell or package manager, and the :nonroot tag
# runs as UID 65532, so a compromised process has very little to work with.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/promptgate /promptgate

# Inside a container the gateway must listen on all interfaces to be
# reachable; the binary's own default stays on loopback.
ENV PROMPTGATE_LISTEN=0.0.0.0:8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/promptgate"]
