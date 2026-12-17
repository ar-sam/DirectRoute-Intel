package darwin

/*
#include "shim.h"
#include <stdlib.h>
*/
import "C"
import (
	"fmt"
	"os"
	"unsafe"
)

func OpenUTUN() (*os.File, string, error) {
	var nameBuf [32]C.char
	fd := C.dr_open_utun(&nameBuf[0], C.size_t(len(nameBuf)))
	if fd < 0 {
		return nil, "", fmt.Errorf("dr_open_utun failed (fd=%d)", int(fd))
	}
	ifname := C.GoString(&nameBuf[0])
	return os.NewFile(uintptr(fd), ifname), ifname, nil
}

func SetInterfaceMTU(ifname string, mtu int) error {
	cName := C.CString(ifname)
	defer C.free(unsafe.Pointer(cName))
	if C.dr_set_iface_mtu(cName, C.int32_t(mtu)) != 0 {
		return fmt.Errorf("dr_set_iface_mtu(%s, %d) failed", ifname, mtu)
	}
	return nil
}
