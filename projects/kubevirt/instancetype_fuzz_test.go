// Copyright 2026 the cncf-fuzzing authors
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
	"testing"

	gofuzzheaders "github.com/AdaLogics/go-fuzz-headers"
	k8sv1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfield "k8s.io/apimachinery/pkg/util/validation/field"

	virtv1 "kubevirt.io/api/core/v1"
	v1beta1 "kubevirt.io/api/instancetype/v1beta1"

	"kubevirt.io/kubevirt/pkg/instancetype/apply"
	"kubevirt.io/kubevirt/pkg/pointer"
)

func customInstancetypeSpecFuzzer() func(*v1beta1.VirtualMachineInstancetypeSpec, gofuzzheaders.Continue) {
	return func(spec *v1beta1.VirtualMachineInstancetypeSpec, c gofuzzheaders.Continue) {
		spec.CPU.Guest = uint32(1 + c.Intn(16))
		spec.Memory.Guest = resource.MustParse(fmt.Sprintf("%dMi", 64+c.Intn(4096)))

		if c.RandBool() {
			spec.Memory.Hugepages = &virtv1.Hugepages{PageSize: "2Mi"}
		}
		if c.RandBool() {
			spec.CPU.DedicatedCPUPlacement = pointer.P(true)
			spec.CPU.IsolateEmulatorThread = pointer.P(c.RandBool())
		}
		if c.RandBool() {
			policy := virtv1.IOThreadsPolicyShared
			if c.RandBool() {
				policy = virtv1.IOThreadsPolicyAuto
			}
			spec.IOThreadsPolicy = &policy
		}
		if c.RandBool() {
			spec.GPUs = []virtv1.GPU{{Name: "gpu0", DeviceName: "nvidia.com/gpu"}}
		}
		if c.RandBool() {
			spec.HostDevices = []virtv1.HostDevice{{Name: "hostdev0", DeviceName: "devices.kubevirt.io/example"}}
		}
		if c.RandBool() {
			spec.NodeSelector = map[string]string{"node-role": "worker"}
		}
	}
}

func customPreferenceSpecFuzzer() func(*v1beta1.VirtualMachinePreferenceSpec, gofuzzheaders.Continue) {
	buses := []virtv1.DiskBus{virtv1.DiskBusVirtio, virtv1.DiskBusSATA, virtv1.DiskBusSCSI}
	return func(spec *v1beta1.VirtualMachinePreferenceSpec, c gofuzzheaders.Continue) {
		spec.Devices = &v1beta1.DevicePreferences{}
		spec.Devices.PreferredDiskBus = buses[c.Intn(len(buses))]
		spec.Devices.PreferredCdromBus = buses[c.Intn(len(buses))]
		spec.Devices.PreferredLunBus = buses[c.Intn(len(buses))]

		models := []string{"virtio", "e1000", "e1000e", "rtl8139"}
		spec.Devices.PreferredInterfaceModel = models[c.Intn(len(models))]

		if c.RandBool() {
			spec.Devices.PreferredInterfaceMasquerade = &virtv1.InterfaceMasquerade{}
		}
		if c.RandBool() {
			spec.Devices.PreferredRng = &virtv1.Rng{}
		}
		if c.RandBool() {
			spec.Devices.PreferredTPM = &virtv1.TPMDevice{}
		}
		inputBuses := []virtv1.InputBus{virtv1.InputBusUSB, virtv1.InputBusVirtio}
		spec.Devices.PreferredInputBus = inputBuses[c.Intn(len(inputBuses))]
		inputTypes := []virtv1.InputType{virtv1.InputTypeTablet, virtv1.InputTypeKeyboard}
		spec.Devices.PreferredInputType = inputTypes[c.Intn(len(inputTypes))]

		if c.RandBool() {
			spec.Clock = &v1beta1.ClockPreferences{}
			spec.Clock.PreferredClockOffset = &virtv1.ClockOffset{}
			if c.RandBool() {
				spec.Clock.PreferredClockOffset.UTC = &virtv1.ClockOffsetUTC{}
			} else {
				tz := virtv1.ClockOffsetTimezone("America/New_York")
				spec.Clock.PreferredClockOffset.Timezone = &tz
			}
			if c.RandBool() {
				spec.Clock.PreferredTimer = &virtv1.Timer{}
			}
		}

		if c.RandBool() {
			spec.Features = &v1beta1.FeaturePreferences{}
			enabled := true
			spec.Features.PreferredAcpi = &virtv1.FeatureState{Enabled: &enabled}
			if c.RandBool() {
				spec.Features.PreferredSmm = &virtv1.FeatureState{Enabled: &enabled}
			}
			if c.RandBool() {
				spec.Features.PreferredHyperv = &virtv1.FeatureHyperv{}
			}
		}

		if c.RandBool() {
			spec.Firmware = &v1beta1.FirmwarePreferences{}
			if c.RandBool() {
				spec.Firmware.PreferredUseBios = pointer.P(true)
			} else {
				spec.Firmware.PreferredEfi = &virtv1.EFI{}
			}
		}

		if c.RandBool() {
			machineTypes := []string{"q35", "pc", "microvm"}
			spec.Machine = &v1beta1.MachinePreferences{
				PreferredMachineType: machineTypes[c.Intn(len(machineTypes))],
			}
		}

		if c.RandBool() {
			spec.CPU = &v1beta1.CPUPreferences{}
			topology := v1beta1.Cores
			if c.RandBool() {
				topology = v1beta1.Threads
			}
			spec.CPU.PreferredCPUTopology = &topology
			spec.CPU.PreferredCPUFeatures = []virtv1.CPUFeature{
				{Name: "aes", Policy: "require"},
			}
		}

		if c.RandBool() {
			seconds := int64(30 + c.Intn(300))
			spec.PreferredTerminationGracePeriodSeconds = &seconds
		}
		if c.RandBool() {
			subdomain := "my-subdomain"
			spec.PreferredSubdomain = &subdomain
		}
	}
}

func customVMISpecFuzzer() func(*virtv1.VirtualMachineInstanceSpec, gofuzzheaders.Continue) {
	return func(spec *virtv1.VirtualMachineInstanceSpec, c gofuzzheaders.Continue) {
		// Generate 1-3 disks with different device types
		numDisks := 1 + c.Intn(3)
		spec.Domain.Devices.Disks = make([]virtv1.Disk, numDisks)
		spec.Volumes = make([]virtv1.Volume, numDisks)

		for i := 0; i < numDisks; i++ {
			name := fmt.Sprintf("disk%d", i)
			disk := virtv1.Disk{Name: name}

			switch c.Intn(3) {
			case 0:
				// Disk device - bus may be unset (to test preference application)
				disk.DiskDevice.Disk = &virtv1.DiskTarget{}
				if c.RandBool() {
					disk.DiskDevice.Disk.Bus = virtv1.DiskBusVirtio
				}
			case 1:
				// CDRom device
				disk.DiskDevice.CDRom = &virtv1.CDRomTarget{}
				if c.RandBool() {
					disk.DiskDevice.CDRom.Bus = virtv1.DiskBusSATA
				}
			case 2:
				// LUN device
				disk.DiskDevice.LUN = &virtv1.LunTarget{}
				if c.RandBool() {
					disk.DiskDevice.LUN.Bus = virtv1.DiskBusSCSI
				}
			}
			spec.Domain.Devices.Disks[i] = disk

			spec.Volumes[i] = virtv1.Volume{
				Name: name,
				VolumeSource: virtv1.VolumeSource{
					ContainerDisk: &virtv1.ContainerDiskSource{
						Image: "kubevirt/cirros-container-disk-demo",
					},
				},
			}
		}

		// Generate 1-2 networks + matching interfaces
		numNets := 1 + c.Intn(2)
		spec.Networks = make([]virtv1.Network, numNets)
		spec.Domain.Devices.Interfaces = make([]virtv1.Interface, numNets)

		for i := 0; i < numNets; i++ {
			name := fmt.Sprintf("net%d", i)
			if i == 0 {
				spec.Networks[i] = virtv1.Network{
					Name:          name,
					NetworkSource: virtv1.NetworkSource{Pod: &virtv1.PodNetwork{}},
				}
			} else {
				spec.Networks[i] = virtv1.Network{
					Name: name,
					NetworkSource: virtv1.NetworkSource{
						Multus: &virtv1.MultusNetwork{NetworkName: "multus-net"},
					},
				}
			}

			iface := virtv1.Interface{Name: name}
			// Some with binding set, some without (to test preference application)
			if c.RandBool() {
				iface.InterfaceBindingMethod = virtv1.InterfaceBindingMethod{
					Masquerade: &virtv1.InterfaceMasquerade{},
				}
			}
			spec.Domain.Devices.Interfaces[i] = iface
		}

		// Set memory
		spec.Domain.Resources.Requests = k8sv1.ResourceList{
			k8sv1.ResourceMemory: resource.MustParse("128Mi"),
		}

		// Randomly set other fields
		if c.RandBool() {
			spec.Domain.CPU = &virtv1.CPU{Cores: uint32(1 + c.Intn(4))}
		}
		if c.RandBool() {
			spec.Domain.Features = &virtv1.Features{
				ACPI: virtv1.FeatureState{},
			}
		}
		if c.RandBool() {
			machineTypes := []string{"q35", "pc"}
			spec.Domain.Machine = &virtv1.Machine{Type: machineTypes[c.Intn(len(machineTypes))]}
		}
		if c.RandBool() {
			spec.Domain.Firmware = &virtv1.Firmware{}
		}
		if c.RandBool() {
			spec.Domain.Clock = &virtv1.Clock{}
		}
		if c.RandBool() {
			seconds := int64(30)
			spec.TerminationGracePeriodSeconds = &seconds
		}
	}
}

func FuzzInstancetypeApply(f *testing.F) {
	f.Add([]byte("seed"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 20 {
			return
		}

		cf := gofuzzheaders.NewConsumer(data)
		cf.AddFuncs([]interface{}{
			customInstancetypeSpecFuzzer(),
			customPreferenceSpecFuzzer(),
			customVMISpecFuzzer(),
		})

		// Generate instancetype spec
		instancetypeSpec := &v1beta1.VirtualMachineInstancetypeSpec{}
		if err := cf.GenerateStruct(instancetypeSpec); err != nil {
			return
		}
		// Safety checks
		if instancetypeSpec.CPU.Guest == 0 {
			instancetypeSpec.CPU.Guest = 1
		}
		if instancetypeSpec.Memory.Guest.IsZero() {
			instancetypeSpec.Memory.Guest = resource.MustParse("128Mi")
		}

		// Generate preference spec
		preferenceSpec := &v1beta1.VirtualMachinePreferenceSpec{}
		if err := cf.GenerateStruct(preferenceSpec); err != nil {
			return
		}

		// Generate VMI spec with populated disks and interfaces
		vmiSpec := &virtv1.VirtualMachineInstanceSpec{}
		if err := cf.GenerateStruct(vmiSpec); err != nil {
			return
		}

		// Generate metadata
		vmiMetadata := &metav1.ObjectMeta{
			Name:      "fuzz-vmi",
			Namespace: "default",
		}

		field := k8sfield.NewPath("spec", "template", "spec")

		applier := apply.NewVMIApplier()
		_ = applier.ApplyToVMI(field, instancetypeSpec, preferenceSpec, vmiSpec, vmiMetadata)
	})
}
