//go:build !linux

package finalityanchorjournal

import "errors"

func Open(string, uint32) (*Store, error) {
	return nil, errors.New("finality anchor journal requires linux")
}
func Create(string, uint32, RecordV1) (*Store, error) {
	return nil, errors.New("finality anchor journal requires linux")
}

type Store struct{}
