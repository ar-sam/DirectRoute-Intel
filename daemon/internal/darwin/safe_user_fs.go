package darwin

/*
#include "shim.h"
#include <stdlib.h>
*/
import "C"
import (
	"strings"
	"unsafe"
)

// GetConsoleUserHome resolves the active GUI console user's UID and validated /Users/* home directory.
// Returns (0, "", false) when no GUI user is logged in (loginwindow / root).
func GetConsoleUserHome() (uid uint32, homeDir string, ok bool) {
	var cUID C.uid_t
	buf := make([]byte, 1024)
	rc := C.dr_get_console_user_home(&cUID, (*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if rc != 1 || cUID == 0 {
		return 0, "", false
	}
	home := strings.TrimSpace(C.GoString((*C.char)(unsafe.Pointer(&buf[0]))))
	if home == "" {
		return 0, "", false
	}
	return uint32(cUID), home, true
}

// ListUserDirSafe lists regular non-hidden file names inside baseDir/relDir using
// hop-by-hop openat(..., O_NOFOLLOW | O_DIRECTORY) owned by expectedUID (capped at 64 entries).
func ListUserDirSafe(expectedUID uint32, baseDir, relDir string) ([]string, bool) {
	if expectedUID == 0 || baseDir == "" {
		return nil, false
	}
	cBase := C.CString(baseDir)
	defer C.free(unsafe.Pointer(cBase))
	cRel := C.CString(relDir)
	defer C.free(unsafe.Pointer(cRel))
	buf := make([]byte, 16384)
	n := C.dr_safe_list_user_dir(C.uid_t(expectedUID), cBase, cRel, (*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n < 0 {
		return nil, false
	}
	if n == 0 {
		return nil, true
	}
	raw := C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s != "" {
			out = append(out, s)
		}
	}
	return out, true
}

// ReadUserFileSafe safely reads baseDir/relPath (up to maxBytes) owned by expectedUID
// with hop-by-hop O_NOFOLLOW, regular-file, nlink==1, and non-world-writable checks.
func ReadUserFileSafe(expectedUID uint32, baseDir, relPath string, maxBytes int) ([]byte, bool) {
	if expectedUID == 0 || baseDir == "" || relPath == "" || maxBytes <= 0 {
		return nil, false
	}
	cBase := C.CString(baseDir)
	defer C.free(unsafe.Pointer(cBase))
	cRel := C.CString(relPath)
	defer C.free(unsafe.Pointer(cRel))
	buf := make([]byte, maxBytes)
	var outLen C.size_t
	rc := C.dr_safe_read_user_file(
		C.uid_t(expectedUID),
		cBase,
		cRel,
		(*C.char)(unsafe.Pointer(&buf[0])),
		C.size_t(maxBytes),
		&outLen,
	)
	if rc != 0 {
		return nil, false
	}
	return buf[:int(outLen)], true
}
