FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/sealfs ./cmd/sealfs

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sealfs /usr/local/bin/sealfs
USER nonroot:nonroot
EXPOSE 8742
ENTRYPOINT ["/usr/local/bin/sealfs"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8742", "-allow-remote"]
