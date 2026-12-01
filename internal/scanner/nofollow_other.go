//go:build !unix

package scanner

import "os"

func openRegularNoFollow(path string) (*os.File, error) {
	if _, err := lstatRegular(path); err != nil {
		return nil, err
	}
	return os.Open(path)
}
