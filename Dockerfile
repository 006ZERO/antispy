FROM golang:1.24 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /antispy ./cmd/antispy

FROM gcr.io/distroless/static-debian12
COPY --from=build /antispy /antispy
EXPOSE 8080
ENTRYPOINT ["/antispy"]
