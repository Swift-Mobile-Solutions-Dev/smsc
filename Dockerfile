# syntax=docker/dockerfile:1
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/smsc ./cmd/smsc \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/smsc /usr/local/bin/smsc
COPY configs/ /etc/smsc/
# /var/lib/smsc holds the SQLite store-and-forward queue; mount a volume here.
COPY --from=build --chown=65532:65532 /out/data /var/lib/smsc
VOLUME ["/var/lib/smsc"]
USER 65532:65532
EXPOSE 9090
ENTRYPOINT ["/usr/local/bin/smsc"]
CMD ["-config", "/etc/smsc/smsc.example.yaml", "-policy", "/etc/smsc/policy.example.yaml", "-admin-addr", "0.0.0.0:9090", "-auth", "token"]
