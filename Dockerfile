FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /c3 ./cmd/c3

FROM scratch
COPY --from=build /c3 /c3
WORKDIR /work
ENTRYPOINT ["/c3"]
