package clash

import (
	"fmt"
)

const ProfileChangedPrefix = "clash: the configuration named is not the one running"

func SelectProxyInProfile(profileID, group, name string) error {
	scope := selectionScope(profileID)
	if err := selectProxyIn(&scope, profileID, group, name); err != nil {
		return bridgeSafeError(err)
	}
	return nil
}

func UnfixProxyInProfile(profileID, group string) error {
	scope := selectionScope(profileID)
	if err := unfixProxyIn(&scope, profileID, group); err != nil {
		return bridgeSafeError(err)
	}
	return nil
}

func selectionScope(profileID string) string {
	if profileID == "" {
		return unnamedSelectionProfile
	}
	return profileID
}

func profileChanged(profileID string) error {
	return fmt.Errorf("%s: %q", ProfileChangedPrefix, profileID)
}
