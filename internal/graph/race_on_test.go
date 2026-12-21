//go:build race

package graph_test

// raceEnabled is true under -race, which slows code several times over, so
// timing budgets are measured without it (make budget).
const raceEnabled = true
