//go:build !windows

package sysvpn

func configurePlatformTUNDirect(_ string, _ string, _ int) (bool, error) {
	return false, nil
}
