FROM golang:1.27-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./
COPY user-agent.json addresses.json sites.txt ./
COPY testdata ./testdata

RUN CGO_ENABLED=0 go test -tags bogdanfinn ./...

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -tags bogdanfinn -ldflags="-s -w" -o checker .

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app
COPY --from=builder /app/checker .
COPY --from=builder /app/sites.txt .

EXPOSE 8081

CMD ["./checker"]
