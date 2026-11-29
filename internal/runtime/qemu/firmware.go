package qemu

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

// FirmwareDescriptorDirs are where QEMU's firmware interoperability
// descriptors (QEMU's docs/interop/firmware.json) live, the way libvirt
// reads them: a distribution's in /usr/share, an administrator's in /etc.
var FirmwareDescriptorDirs = []string{"/etc/qemu/firmware", "/usr/share/qemu/firmware"}

// Firmware is what a firmware code image's descriptor says about it.
type Firmware struct {
	// Descriptor is the file that described the code image, empty when
	// none did.
	Descriptor string
	// RequiresSMM: the firmware keeps its variable store writable only in
	// System Management Mode (an EDK2 build with SMM_REQUIRE, every Secure
	// Boot build of OVMF). The machine must then run with smm=on and the
	// variable store flash marked secure (Spec.SMM), or the firmware does
	// not start.
	RequiresSMM bool
	// SecureBoot: the firmware enforces Secure Boot once a platform key is
	// enrolled (uefivars.EnrollSecureBoot).
	SecureBoot bool
	// EnrolledKeys: the variable store template ships with keys (Microsoft's
	// or a distribution's) already enrolled.
	EnrolledKeys bool
}

// firmwareDescriptor is the part of a firmware.json document Probe reads.
type firmwareDescriptor struct {
	Mapping struct {
		Device     string `json:"device"`
		Executable struct {
			Filename string `json:"filename"`
		} `json:"executable"`
	} `json:"mapping"`
	Features []string `json:"features"`
}

// ProbeFirmware returns what the descriptor of the firmware code image
// code says about it, looked up in dirs (FirmwareDescriptorDirs when nil):
// the first descriptor, in the file name order QEMU and libvirt use, whose
// flash mapping names code (symbolic links resolved on both sides). A code
// image no descriptor names, or an unreadable directory, is a zero Firmware:
// no SMM, no Secure Boot.
func ProbeFirmware(code string, dirs ...string) Firmware {
	if len(dirs) == 0 {
		dirs = FirmwareDescriptorDirs
	}
	want := resolve(code)
	var files []string
	seen := map[string]bool{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			// A file of the same name in an earlier directory overrides
			// the later one, as for QEMU.
			if e.IsDir() || filepath.Ext(e.Name()) != ".json" || seen[e.Name()] {
				continue
			}
			seen[e.Name()] = true
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Slice(files, func(i, j int) bool { return filepath.Base(files[i]) < filepath.Base(files[j]) })
	for _, f := range files {
		data, err := os.ReadFile(f) // #nosec G304 -- a firmware descriptor of the descriptor directories
		if err != nil {
			continue
		}
		var d firmwareDescriptor
		if json.Unmarshal(data, &d) != nil || d.Mapping.Device != "flash" || d.Mapping.Executable.Filename == "" {
			continue
		}
		if resolve(d.Mapping.Executable.Filename) != want {
			continue
		}
		return Firmware{
			Descriptor:   f,
			RequiresSMM:  slices.Contains(d.Features, "requires-smm"),
			SecureBoot:   slices.Contains(d.Features, "secure-boot"),
			EnrolledKeys: slices.Contains(d.Features, "enrolled-keys"),
		}
	}
	return Firmware{}
}

// resolve is path with its symbolic links resolved, or path itself when it
// cannot be.
func resolve(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	return filepath.Clean(path)
}
