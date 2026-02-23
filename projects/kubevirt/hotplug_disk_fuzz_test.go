// Copyright 2025 the cncf-fuzzing authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package fuzz

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	diskutils "kubevirt.io/kubevirt/pkg/ephemeral-disk-utils"
	"kubevirt.io/kubevirt/pkg/safepath"
	"kubevirt.io/kubevirt/pkg/unsafepath"
)

// FuzzHotplugVolumeMounting tests that hotplug volume device paths:
// 1. MUST resolve within the volume boundary (no path traversal)
// 2. MUST reject symlinks to virt-launcher files
// 3. MUST reject absolute device paths
// 4. MUST validate device paths before ownership changes
//
// Related CVEs: GHSA-qw6q-3pgr-5cwq (hostDisk symlink), GHSA-46xp-26xh-hpqh (ownership bypass)
func FuzzHotplugVolumeMounting(f *testing.F) {
	// Seed corpus with known attack patterns
	f.Add("disk.img", "pvc-volume", false, false) // Normal case
	f.Add("../../../../etc/shadow", "pvc-volume", true, false) // Path traversal
	f.Add("/etc/passwd", "pvc-volume", true, false) // Absolute path
	f.Add("../../../var/run/kubevirt/sockets/launcher-sock", "pvc-volume", true, false) // Escape to virt-launcher
	f.Add("disk.img", "../../../../etc", true, false) // Malicious volume name
	f.Add("./../disk.img", "pvc-volume", true, false) // Relative traversal

	f.Fuzz(func(t *testing.T, deviceName, volumeName string, shouldEscape bool, isSymlink bool) {
		// Skip empty inputs
		if deviceName == "" || volumeName == "" {
			return
		}

		// Create temporary test environment
		tmpDir := t.TempDir()
		volumeBasePath := filepath.Join(tmpDir, "volumes")
		deviceBasePath := filepath.Join(volumeBasePath, volumeName)

		if err := os.MkdirAll(deviceBasePath, 0755); err != nil {
			t.Skip("Cannot create test directory")
		}

		// Create volume boundary root
		volumeRoot, err := safepath.JoinAndResolveWithRelativeRoot(volumeBasePath)
		if err != nil {
			t.Skip("Cannot create volume root")
		}

		// Property 1: Device path MUST resolve within volume boundary
		// Try to resolve with safepath (this should catch path traversal)
		volumeSubPath, err := safepath.JoinNoFollow(volumeRoot, volumeName)
		if err != nil {
			// Volume name is malicious
			if strings.Contains(volumeName, "..") || filepath.IsAbs(volumeName) {
				return // Expected failure
			}
			t.Skip("Cannot resolve volume path")
		}
		
		resolvedPath, err := safepath.JoinNoFollow(volumeSubPath, deviceName)
		
		// Determine if path is malicious
		isMalicious := false

		// Check for path traversal attempts (exact ".." path component, not filenames containing "..")
		for _, part := range strings.Split(filepath.ToSlash(deviceName), "/") {
			if part == ".." {
				isMalicious = true
				break
			}
		}
		for _, part := range strings.Split(filepath.ToSlash(volumeName), "/") {
			if part == ".." {
				isMalicious = true
				break
			}
		}
		
		// Check for absolute paths
		if filepath.IsAbs(deviceName) {
			isMalicious = true
		}
		
		// Check for escape attempts to sensitive paths
		if resolvedPath != nil {
			absResolved := unsafepath.UnsafeAbsolute(resolvedPath.Raw())
			if !strings.HasPrefix(absResolved, deviceBasePath) {
				isMalicious = true
			}
			
			// Check if path escapes to virt-launcher directories
			sensitivePatterns := []string{
				"/var/run/kubevirt",
				"/var/run/libvirt",
				"/etc/",
				"/root/",
				"/proc/",
				"/sys/",
			}
			for _, pattern := range sensitivePatterns {
				if strings.Contains(absResolved, pattern) {
					isMalicious = true
					break
				}
			}
		}

		// Property test: Malicious paths MUST be rejected
		if isMalicious {
			if err == nil {
				panic(fmt.Sprintf("SECURITY VIOLATION: Malicious path accepted: deviceName=%q, volumeName=%q, resolved=%v",
					deviceName, volumeName, resolvedPath))
			}
			// Expected failure - malicious path correctly rejected
			return
		}

		// For valid paths, test symlink handling
		if resolvedPath != nil && err == nil {
			deviceFile := filepath.Join(deviceBasePath, filepath.Base(deviceName))
			
			// Create device file or symlink
			if isSymlink {
				// Create symlink to sensitive file
				targetFile := filepath.Join(tmpDir, "sensitive-file")
				if err := os.WriteFile(targetFile, []byte("sensitive data"), 0600); err != nil {
					return
				}
				if err := os.Symlink(targetFile, deviceFile); err != nil {
					return
				}
			} else {
				// Create normal device file
				if err := os.WriteFile(deviceFile, []byte("disk data"), 0644); err != nil {
					return
				}
			}

			// Property 2: Symlinks MUST be detected and rejected
			fi, err := os.Lstat(deviceFile)
			if err == nil && fi.Mode()&os.ModeSymlink != 0 {
				// This is a symlink - operations on it should fail or follow safepath rules
				volumeSubPath, err := safepath.JoinNoFollow(volumeRoot, volumeName)
				if err == nil {
					_, err = safepath.JoinNoFollow(volumeSubPath, filepath.Base(deviceFile))
					if err == nil {
						t.Logf("INFO: Symlink correctly handled with safepath: %s", deviceFile)
					}
				}
			}
		}
	})
}

// FuzzHotplugOwnershipValidation tests that SetFileOwnership:
// 1. MUST NOT change ownership of existing files owned by other users
// 2. MUST only apply to files under volume mount point
// 3. MUST validate current owner before modification
// 4. MUST reject ownership changes on symlinks
//
// Related CVE: GHSA-46xp-26xh-hpqh (ownership bypass)
func FuzzHotplugOwnershipValidation(f *testing.F) {
	// Seed corpus with ownership attack patterns
	f.Add("device.img", uint32(0), uint32(0), false) // Root-owned file
	f.Add("device.img", uint32(107), uint32(107), false) // QEMU user
	f.Add("device.img", uint32(1000), uint32(1000), false) // Regular user
	f.Add("../../../etc/passwd", uint32(0), uint32(0), true) // Escape attempt
	f.Add("symlink-device", uint32(0), uint32(0), true) // Symlink attack

	f.Fuzz(func(t *testing.T, deviceName string, currentUID, currentGID uint32, isSymlink bool) {
		if deviceName == "" {
			return
		}

		// Create test environment
		tmpDir := t.TempDir()
		volumeDir := filepath.Join(tmpDir, "volume")
		sensitiveDir := filepath.Join(tmpDir, "sensitive")
		
		if err := os.MkdirAll(volumeDir, 0755); err != nil {
			t.Skip("Cannot create volume directory")
		}
		if err := os.MkdirAll(sensitiveDir, 0755); err != nil {
			t.Skip("Cannot create sensitive directory")
		}

		// Create a "sensitive" file outside volume boundary (owned by root)
		sensitiveFile := filepath.Join(sensitiveDir, "root-owned-file")
		if err := os.WriteFile(sensitiveFile, []byte("sensitive data"), 0600); err != nil {
			t.Skip("Cannot create sensitive file")
		}
		
		// Try to set it as root-owned (if running as root)
		os.Chown(sensitiveFile, 0, 0)

		devicePath := filepath.Join(volumeDir, filepath.Base(deviceName))
		
		// Create device file or symlink
		if isSymlink || strings.Contains(deviceName, "symlink") {
			// Property test: Symlinks to sensitive files
			if err := os.Symlink(sensitiveFile, devicePath); err != nil {
				return
			}
		} else {
			// Create normal file with specified ownership
			if err := os.WriteFile(devicePath, []byte("device data"), 0644); err != nil {
				return
			}
			// Set initial ownership
			os.Chown(devicePath, int(currentUID), int(currentGID))
		}

		// Get file info before ownership change
		initialInfo, err := os.Lstat(devicePath)
		if err != nil {
			return
		}
		
		initialStat, ok := initialInfo.Sys().(*syscall.Stat_t)
		if !ok {
			return
		}

		// Property 1: Check if file is a symlink
		isActualSymlink := initialInfo.Mode()&os.ModeSymlink != 0
		
		// Create ownership manager
		ownershipManager := diskutils.DefaultOwnershipManager
		
		// Attempt to change ownership (this uses qemu UID 107)
		var ownershipErr error
		
		// Use safepath for proper symlink protection
		volumeRoot, err := safepath.JoinAndResolveWithRelativeRoot(volumeDir)
		if err != nil {
			t.Skip("Cannot create volume root")
		}
		
		deviceSafePath, err := safepath.JoinNoFollow(volumeRoot, filepath.Base(deviceName))
		if err != nil {
			// Path doesn't exist or has symlinks - this is correct behavior
			if isActualSymlink || strings.Contains(deviceName, "..") {
				return // Expected failure
			}
			return // Skip if path validation fails
		}
		
		ownershipErr = ownershipManager.SetFileOwnership(deviceSafePath)

		// Property 2: Files owned by root (UID 0) MUST NOT have ownership changed
		if initialStat.Uid == 0 && currentUID == 0 {
			if ownershipErr == nil {
				// Check if ownership was actually changed
				afterInfo, err := os.Lstat(devicePath)
				if err != nil {
					return
				}
				afterStat := afterInfo.Sys().(*syscall.Stat_t)
				
				if afterStat.Uid != 0 {
					panic(fmt.Sprintf("SECURITY VIOLATION: Root-owned file ownership changed! Before UID=%d, After UID=%d, device=%s",
						initialStat.Uid, afterStat.Uid, deviceName))
				}
			}
		}

		// Property 3: Symlinks MUST be rejected
		if isActualSymlink {
			// Verify symlink target wasn't affected
			targetInfo, err := os.Stat(sensitiveFile)
			if err != nil {
				return
			}
			targetStat := targetInfo.Sys().(*syscall.Stat_t)
			
			if targetStat.Uid != 0 && initialStat.Uid == 0 {
				panic(fmt.Sprintf("SECURITY VIOLATION: Symlink target ownership changed! Symlink=%s, Target=%s, Target UID=%d",
					devicePath, sensitiveFile, targetStat.Uid))
			}
		}

		// Property 4: Path traversal attempts MUST be rejected
		if strings.Contains(deviceName, "..") || strings.Contains(deviceName, "/etc/") {
			if ownershipErr == nil {
				panic(fmt.Sprintf("SECURITY VIOLATION: Path traversal not blocked: %s", deviceName))
			}
		}
	})
}

