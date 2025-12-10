FROM golang:alpine AS builder

WORKDIR /app

COPY go.mod go.sum* ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o oauth-sniper .

FROM alpine:latest

RUN apk --no-cache add \
    ca-certificates \
    tzdata \
    chromium \
    chromium-chromedriver \
    nss \
    freetype \
    freetype-dev \
    harfbuzz \
    ttf-freefont

WORKDIR /root/

COPY --from=builder /app/oauth-sniper .

ENV CHROMIUM_FLAGS="--headless --disable-gpu --no-sandbox --disable-dev-shm-usage"

ENTRYPOINT ["./oauth-sniper"]

