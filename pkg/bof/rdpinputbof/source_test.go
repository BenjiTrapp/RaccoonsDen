package rdpinputbof

import "os"

// readCSource reads the BOF's C source from the repository, for the test that
// pins the batch limit on both sides of the boundary.
func readCSource() (string, error) {
	b, err := os.ReadFile("../../../bof-src/rdpinput/rdpinput.c")
	if err != nil {
		return "", err
	}
	return string(b), nil
}
