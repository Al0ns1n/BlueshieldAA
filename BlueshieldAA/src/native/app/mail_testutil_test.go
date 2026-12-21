package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"time"
)

func httptestServer(h http.HandlerFunc) *httptest.Server { return httptest.NewServer(h) }
func urlParse(s string) (*url.URL, error)                { return url.Parse(s) }
func contextTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
