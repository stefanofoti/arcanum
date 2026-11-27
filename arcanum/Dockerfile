# Arcanum and the provider mock, one image (decision 34: one static binary).
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
# Optional: behind a TLS-intercepting proxy, pass its CA bundle with
#   docker build --secret id=extra_ca,src=/path/to/ca-bundle.crt .
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then export SSL_CERT_FILE=/run/secrets/extra_ca; fi; \
    go mod download
COPY . .
# The release, one image tag per release (design R27): shown by
# `arcanum -version`, in the start-up log and in the image label.
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/arcanum ./cmd/arcanum \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/provider-mock ./cmd/provider-mock

FROM alpine:3.22
ARG VERSION=dev
LABEL org.opencontainers.image.version=${VERSION}
RUN adduser -D -H -u 10001 arcanum \
 && mkdir -p /run/arcanum && chown arcanum /run/arcanum && chmod 700 /run/arcanum   # admin socket (section 4.8)
COPY --from=build /out/ /usr/local/bin/
USER arcanum
ENTRYPOINT ["arcanum"]
