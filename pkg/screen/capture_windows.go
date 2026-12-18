//go:build windows

package screen

import (
	"bytes"
	"image"
	"image/jpeg"
	"syscall"
	"unsafe"
)

var (
	user32 = syscall.NewLazyDLL("user32.dll")
	gdi32  = syscall.NewLazyDLL("gdi32.dll")

	procGetDC                  = user32.NewProc("GetDC")
	procReleaseDC              = user32.NewProc("ReleaseDC")
	procGetSystemMetrics       = user32.NewProc("GetSystemMetrics")
	procCreateCompatibleDC     = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = gdi32.NewProc("CreateCompatibleBitmap")
	procDeleteDC               = gdi32.NewProc("DeleteDC")
	procDeleteObject           = gdi32.NewProc("DeleteObject")
	procSelectObject           = gdi32.NewProc("SelectObject")
	procBitBlt                 = gdi32.NewProc("BitBlt")
	procGetDIBits              = gdi32.NewProc("GetDIBits")
)

const (
	smCxScreen = 0
	smCyScreen = 1
	srcCopy    = 0x00CC0020
)

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

func ScreenSize() (int, int) {
	w, _, _ := procGetSystemMetrics.Call(smCxScreen)
	h, _, _ := procGetSystemMetrics.Call(smCyScreen)
	return int(w), int(h)
}

func CaptureJPEG(quality int) ([]byte, int, int, error) {
	w, h := ScreenSize()
	if w == 0 || h == 0 {
		return nil, 0, 0, errNoDisplay
	}

	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return nil, 0, 0, errNoDisplay
	}
	defer procReleaseDC.Call(0, hdc)

	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	if memDC == 0 {
		return nil, 0, 0, errNoDisplay
	}
	defer procDeleteDC.Call(memDC)

	hBmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(w), uintptr(h))
	if hBmp == 0 {
		return nil, 0, 0, errNoDisplay
	}
	defer procDeleteObject.Call(hBmp)

	procSelectObject.Call(memDC, hBmp)
	procBitBlt.Call(memDC, 0, 0, uintptr(w), uintptr(h), hdc, 0, 0, srcCopy)

	bi := bitmapInfoHeader{
		Size:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		Width:    int32(w),
		Height:   -int32(h),
		Planes:   1,
		BitCount: 32,
	}

	stride := w * 4
	pixels := make([]byte, stride*h)
	ret, _, _ := procGetDIBits.Call(memDC, hBmp, 0, uintptr(h),
		uintptr(unsafe.Pointer(&pixels[0])),
		uintptr(unsafe.Pointer(&bi)), 0)
	if ret == 0 {
		return nil, 0, 0, errNoDisplay
	}

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		srcOff := y * stride
		dstOff := y * img.Stride
		for x := 0; x < w; x++ {
			s := srcOff + x*4
			d := dstOff + x*4
			img.Pix[d+0] = pixels[s+2]
			img.Pix[d+1] = pixels[s+1]
			img.Pix[d+2] = pixels[s+0]
			img.Pix[d+3] = 255
		}
	}

	var buf bytes.Buffer
	buf.Grow(w * h / 10)
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, 0, 0, err
	}

	return buf.Bytes(), w, h, nil
}
