FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /policy-engine .

FROM alpine:3.20
WORKDIR /app
COPY --from=build /policy-engine /app/policy-engine
COPY static rules.yaml ./
COPY chart ./chart
ENV PORT=8000
EXPOSE 8000
CMD ["/app/policy-engine"]
