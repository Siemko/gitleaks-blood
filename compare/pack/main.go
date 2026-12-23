// Command pack compresses standard input with the libraries gitleaks unpacks with, for formats that
// have no common program. The only argument is the ending of the file name.
package main

import (
	"io"
	"os"

	"github.com/mholt/archives"
)

func main() {
	format := map[string]archives.Compressor{"br": archives.Brotli{Quality: 9}, "sz": archives.Sz{}, "mz": archives.MinLZ{}, "lz": archives.Lzip{}}[os.Args[1]]
	w, err := format.OpenWriter(os.Stdout)
	if err == nil {
		_, err = io.Copy(w, os.Stdin)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		panic(err)
	}
}
