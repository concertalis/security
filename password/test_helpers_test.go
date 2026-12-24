package password

import "context"

type mapLookup map[string]User

func (m mapLookup) Lookup(_ context.Context, username string) (User, bool, error) {
	user, ok := m[username]
	return user, ok, nil
}
