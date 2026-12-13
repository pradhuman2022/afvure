package worker

import "example.com/tplx"

// Run renders every job it is handed.
func Run(jobs <-chan []byte, opts tplx.Options) {
	engine := tplx.New(opts)
	for job := range jobs {
		engine.Render(job)
	}
}
