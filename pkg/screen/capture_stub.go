//go:build !windows && !darwin

package screen

func ScreenSize() (int, int) { return 0, 0 }

func CaptureJPEG(quality int) ([]byte, int, int, error) {
	return nil, 0, 0, errNoDisplay
}
