package darwin

/*
#cgo CFLAGS: -mmacosx-version-min=12.0 -Wall -Wextra -Wno-unused-variable -Wno-unused-parameter
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation -framework SystemConfiguration -lbsm
#include "shim.h"
#include <stdlib.h>
*/
import "C"
