//go:build windows

package main

import (
	"unsafe"

	"gioui.org/app"
	"golang.org/x/sys/windows"
)

var (
	dwmapiDLL                 = windows.NewLazySystemDLL("dwmapi.dll")
	procDwmSetWindowAttribute = dwmapiDLL.NewProc("DwmSetWindowAttribute")
)

const (
	dwmwaUseImmersiveDarkMode    = 20
	dwmwaUseImmersiveDarkModeOld = 19
)

func applyPlatformWindowView(ev app.ViewEvent) {
	wev, ok := ev.(app.Win32ViewEvent)
	if !ok || wev.HWND == 0 {
		return
	}
	if err := procDwmSetWindowAttribute.Find(); err != nil {
		return
	}
	var dark int32 = 1
	_, _, _ = procDwmSetWindowAttribute.Call(
		wev.HWND,
		dwmwaUseImmersiveDarkMode,
		uintptr(unsafe.Pointer(&dark)),
		unsafe.Sizeof(dark),
	)
	_, _, _ = procDwmSetWindowAttribute.Call(
		wev.HWND,
		dwmwaUseImmersiveDarkModeOld,
		uintptr(unsafe.Pointer(&dark)),
		unsafe.Sizeof(dark),
	)
}
