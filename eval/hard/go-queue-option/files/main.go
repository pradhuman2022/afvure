package main

import (
	"io"
	"net/http"

	"example.com/render/worker"
)

func main() {
	jobs := make(chan []byte, 16)
	go worker.Run(jobs, loadConfig())

	http.HandleFunc("/jobs", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		jobs <- body
		w.WriteHeader(http.StatusAccepted)
	})
	http.ListenAndServe(":8080", nil)
}
