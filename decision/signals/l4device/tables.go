package l4device

// This file holds the data tables of the L4 collector. Every row has a unit
// test (tables_test.go) so a row can be edited without re-reading the rules.

// rendererRow matches a lower-case substring of "<vendor> <renderer>" (WebGL
// unmasked strings, ANGLE wrappers included) or of the WebGPU adapter strings.
type rendererRow struct {
	sub   string  // lower-case substring
	subB  []byte  // sub as bytes, filled by init
	name  string  // human label (evidence)
	score float64 // 1 = unambiguous software rasteriser, lower = VM / RDP / fallback driver that real users have
	src   string  // where the string comes from
}

// softwareRenderers: highest score of all matching rows wins.
//
// Real users do hit these: Chrome falls back to SwiftShader when the GPU is on
// the blocklist, Linux desktops without a GPU run llvmpipe, RDP sessions and
// hypervisors expose Basic Render Driver / SVGA / VirtualBox adapters. That is
// why the rows are scored below 1 for everything except SwiftShader and why
// the signal weight alone stays under the Challenge band (see README).
var softwareRenderers = []rendererRow{
	{"swiftshader", nil, "SwiftShader", 1.0, "Chrome headless / blocklisted GPU: 'Google SwiftShader', 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) ...)'"},
	{"subzero", nil, "SwiftShader (Subzero)", 1.0, "SwiftShader's JIT back-end name inside ANGLE strings"},
	{"softpipe", nil, "Mesa softpipe", 0.9, "Mesa reference software rasteriser"},
	{"mesa offscreen", nil, "Mesa OffScreen", 0.9, "Mesa OSMesa, used by headless Firefox/Chrome in containers"},
	{"llvmpipe", nil, "Mesa llvmpipe", 0.85, "Mesa LLVM software rasteriser (headless Linux; also GPU-less Linux desktops)"},
	{"software rasterizer", nil, "Mesa swrast", 0.85, "'Mesa Software Rasterizer' / 'Software Rasterizer'"},
	{"swrast", nil, "Mesa swrast", 0.85, "Mesa DRI swrast driver"},
	{"apple software renderer", nil, "Apple Software Renderer", 0.6, "very old macOS without GPU acceleration"},
	{"microsoft basic render", nil, "Microsoft Basic Render Driver", 0.35, "WARP: RDP sessions, Windows safe mode, driver-less VMs"},
	{"gdi generic", nil, "GDI Generic", 0.5, "legacy Windows software OpenGL"},
	{"vmware", nil, "VMware SVGA", 0.3, "VMware guest; legitimate VDI/VM users"},
	{"svga3d", nil, "VMware SVGA", 0.3, "VMware guest (Mesa svga driver)"},
	{"virtualbox", nil, "VirtualBox", 0.3, "VirtualBox guest additions"},
	{"vbox", nil, "VirtualBox", 0.3, "VirtualBox 'VBoxVGA' / 'VBoxSVGA'"},
	{"parallels", nil, "Parallels", 0.3, "Parallels Desktop guest"},
	{"hyper-v", nil, "Hyper-V", 0.3, "Hyper-V synthetic video"},
	{"qemu", nil, "QEMU", 0.35, "QEMU/KVM emulated adapters"},
	{"cirrus", nil, "Cirrus VGA", 0.35, "QEMU/KVM Cirrus adapter"},
	{"bochs", nil, "Bochs VGA", 0.35, "QEMU/KVM Bochs adapter"},
}

func init() {
	for i := range softwareRenderers {
		softwareRenderers[i].subB = []byte(softwareRenderers[i].sub)
	}
}

// Font tables: OS membership bit masks of the sensor's fixed font probe list
// (sensor/src/probes/fontlist.ts). Only fonts that are *exclusive* to a family of
// operating systems are used as evidence; the sensor's width-comparison probe
// also reports substituted fonts (T-021 fixtures: "Helvetica" and "Gill Sans" were
// "found" on Windows), so ambiguous names are deliberately absent.
const (
	osWin     uint8 = 1 << iota // Windows
	osMac                       // macOS and iOS
	osLinux                     // desktop Linux
	osAndroid                   // Android
)

var fontOS = map[string]uint8{
	// Windows only (ships with Windows / Office)
	"Segoe UI": osWin, "Calibri": osWin, "Cambria": osWin, "Consolas": osWin,
	"Segoe UI Emoji": osWin, "Microsoft YaHei": osWin, "Lucida Console": osWin,
	// macOS / iOS only
	"Helvetica Neue": osMac, "Menlo": osMac, "Monaco": osMac, "Lucida Grande": osMac,
	"Avenir": osMac, "Avenir Next": osMac, "Optima": osMac, "Futura": osMac,
	"Apple Color Emoji": osMac, "PingFang SC": osMac, "Geneva": osMac,
	// Linux distributions (also installed by LibreOffice/apps elsewhere, hence "2 fonts" threshold)
	"DejaVu Sans": osLinux, "DejaVu Sans Mono": osLinux, "Liberation Sans": osLinux,
	"Liberation Serif": osLinux, "Ubuntu": osLinux, "Cantarell": osLinux, "FreeSans": osLinux,
	// Linux and Android (Noto ships on both)
	"Noto Sans": osLinux | osAndroid, "Noto Color Emoji": osLinux | osAndroid,
	// Android only
	"Roboto": osAndroid, "Roboto Mono": osAndroid, "Noto Sans CJK JP": osAndroid,
	"Droid Sans": osAndroid, "Droid Serif": osAndroid, "Samsung Sans": osAndroid, "Google Sans": osAndroid,
}
