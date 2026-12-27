// SPDX-License-Identifier: Apache-2.0

// Texts that no instruction refers to, only the headers of a table (build-go-headers.sh).
package main

var moods = [...]string{"brisk and early", "rather overcast", "quite undecided"}

var turn int

func main() {
	for range moods {
		println(moods[turn%len(moods)], "is the mood")
		turn++
	}
}
