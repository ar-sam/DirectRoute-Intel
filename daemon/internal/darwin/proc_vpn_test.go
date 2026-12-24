package darwin

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsKnownVPNDaemonExcludesGenericAppexAndSystemNE(t *testing.T) {
	// Must NOT match unrelated macOS extensions (e.g. WallpaperAerialsExtension PID 497).
	if isKnownVPNDaemonProcess(ProcessInfo{
		PID:  497,
		Name: "WallpaperAerialsExtension",
		Path: "/System/Library/ExtensionKit/Extensions/WallpaperAerialsExtension.appex/Contents/MacOS/WallpaperAerialsExtension",
	}) {
		t.Fatal("WallpaperAerialsExtension.appex must NOT be classified as a VPN daemon")
	}
	if isKnownVPNDaemonProcess(ProcessInfo{
		PID:  221,
		Name: "nesessionmanager",
		Path: "/usr/libexec/nesessionmanager",
	}) {
		t.Fatal("nesessionmanager must NOT be blindly classified as a VPN daemon")
	}
	if isKnownVPNDaemonProcess(ProcessInfo{
		PID:  290,
		Name: "neagent",
		Path: "/usr/libexec/neagent",
	}) {
		t.Fatal("neagent must NOT be blindly classified as a VPN daemon")
	}

	// Real VPN processes MUST match.
	for _, p := range []ProcessInfo{
		{PID: 285, Name: "ovpnagent", Path: "/Library/Frameworks/OpenVPNConnect.framework/Versions/Current/usr/sbin/ovpnagent"},
		{PID: 971, Name: "OpenVPN Connect", Path: "/Applications/OpenVPN Connect/OpenVPN Connect.app/Contents/MacOS/OpenVPN Connect"},
		{PID: 1200, Name: "WireGuardNetwork", Path: "/Applications/WireGuard.app/Contents/PlugIns/WireGuardNetworkExtension.appex/Contents/MacOS/WireGuardNetworkExtension"},
		{PID: 1300, Name: "amneziawg-go", Path: "/Applications/AmneziaVPN.app/Contents/MacOS/amneziawg-go"},
	} {
		if !isKnownVPNDaemonProcess(p) {
			t.Fatalf("expected VPN daemon %+v to match", p)
		}
	}

	// Synthetic packet-tunnel .appex MUST match; non-packet-tunnel .appex MUST NOT match.
	tmp := t.TempDir()
	ptBin := filepath.Join(tmp, "CustomVPN.appex", "Contents", "MacOS", "CustomVPN")
	_ = os.MkdirAll(filepath.Dir(ptBin), 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "CustomVPN.appex", "Contents", "Info.plist"),
		[]byte(`<plist><dict><key>NSExtensionPointIdentifier</key><string>com.apple.networkextension.packet-tunnel</string></dict></plist>`), 0o644)
	if !isKnownVPNDaemonProcess(ProcessInfo{PID: 1400, Name: "CustomVPN", Path: ptBin}) {
		t.Fatal("packet-tunnel .appex must be matched")
	}

	otherBin := filepath.Join(tmp, "ShareExt.appex", "Contents", "MacOS", "ShareExt")
	_ = os.MkdirAll(filepath.Dir(otherBin), 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "ShareExt.appex", "Contents", "Info.plist"),
		[]byte(`<plist><dict><key>NSExtensionPointIdentifier</key><string>com.apple.share-services</string></dict></plist>`), 0o644)
	if isKnownVPNDaemonProcess(ProcessInfo{PID: 1401, Name: "ShareExt", Path: otherBin}) {
		t.Fatal("non-packet-tunnel .appex must NOT be matched")
	}
}
