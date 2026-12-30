.PHONY: test zip
test:
	go vet ./...
	go test -race ./...

zip:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags lambda.norpc -ldflags="-s -w" -o bootstrap .
	zip -q -X vigia-lambda-arm64.zip bootstrap && rm bootstrap
