package clash

import "github.com/ProjectClash/Clash/component/profile/cachefile"

const unnamedSelectionProfile = "unnamed"

func (s *BoxService) SetSelectionProfile(profileID string) {
	s.selectionProfile.Store(&profileID)
}

func (s *BoxService) applyConfigUnderSelectionProfile(apply func()) {
	profile := ""
	if named := s.selectionProfile.Load(); named != nil {
		profile = *named
	}
	if profile == "" {
		profile = unnamedSelectionProfile
	}
	cachefile.PublishSelections(profile, apply)
}
