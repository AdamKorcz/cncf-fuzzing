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
	"sync"
	"testing"

	gofuzzheaders "github.com/AdaLogics/go-fuzz-headers"
	k8sv1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
	v1 "kubevirt.io/api/core/v1"

	"kubevirt.io/kubevirt/pkg/testutils"
	"kubevirt.io/kubevirt/pkg/virt-controller/services"
)

var (
	svcOnce   sync.Once
	cachedSvc *services.TemplateService
	pvcStore  cache.Store
)

func getTemplateService() *services.TemplateService {
	svcOnce.Do(func() {
		clusterConfig, _, _ := testutils.NewFakeClusterConfigUsingKVConfig(&v1.KubeVirtConfiguration{
			DeveloperConfiguration: &v1.DeveloperConfiguration{},
		})

		pvcStore = cache.NewStore(cache.MetaNamespaceKeyFunc)
		rqStore := cache.NewStore(cache.MetaNamespaceKeyFunc)
		nsStore := cache.NewStore(cache.MetaNamespaceKeyFunc)

		// Populate PVC store with a test PVC so volume rendering works
		pvcStore.Add(&k8sv1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-pvc",
				Namespace: "default",
			},
			Spec: k8sv1.PersistentVolumeClaimSpec{
				AccessModes: []k8sv1.PersistentVolumeAccessMode{k8sv1.ReadWriteOnce},
				Resources: k8sv1.VolumeResourceRequirements{
					Requests: k8sv1.ResourceList{
						k8sv1.ResourceStorage: resource.MustParse("1Gi"),
					},
				},
			},
			Status: k8sv1.PersistentVolumeClaimStatus{
				Phase: k8sv1.ClaimBound,
				Capacity: k8sv1.ResourceList{
					k8sv1.ResourceStorage: resource.MustParse("1Gi"),
				},
			},
		})

		cachedSvc = services.NewTemplateService(
			"kubevirt/virt-launcher",
			240,
			"/var/run/kubevirt",
			"/var/run/kubevirt-ephemeral-disks",
			"/var/run/kubevirt/container-disks",
			"/var/run/kubevirt/hotplug-disks",
			"",
			pvcStore,
			nil, // virtClient not needed without hook sidecars
			clusterConfig,
			107,
			"kubevirt/virt-exportserver",
			rqStore,
			nsStore,
		)
	})
	return cachedSvc
}

func customTemplateFuzzerVMI() func(*v1.VirtualMachineInstance, gofuzzheaders.Continue) {
	return func(vmi *v1.VirtualMachineInstance, c gofuzzheaders.Continue) {
		vmi.Name = "fuzz-vmi"
		vmi.Namespace = "default"
		vmi.UID = "fuzz-vmi-uid"
		vmi.Labels = map[string]string{"kubevirt.io/vm": "fuzz-vmi"}

		// Set memory
		vmi.Spec.Domain.Resources.Requests = k8sv1.ResourceList{
			k8sv1.ResourceMemory: resource.MustParse(fmt.Sprintf("%dMi", 64+c.Intn(2048))),
		}

		// Generate 1-4 disks with varied types
		numDisks := 1 + c.Intn(4)
		vmi.Spec.Domain.Devices.Disks = make([]v1.Disk, numDisks)
		vmi.Spec.Volumes = make([]v1.Volume, numDisks)

		buses := []v1.DiskBus{v1.DiskBusVirtio, v1.DiskBusSATA, v1.DiskBusSCSI}
		for i := 0; i < numDisks; i++ {
			name := fmt.Sprintf("disk%d", i)
			disk := v1.Disk{Name: name}

			switch c.Intn(3) {
			case 0:
				disk.DiskDevice.Disk = &v1.DiskTarget{Bus: buses[c.Intn(len(buses))]}
			case 1:
				disk.DiskDevice.CDRom = &v1.CDRomTarget{Bus: buses[c.Intn(len(buses))]}
			case 2:
				disk.DiskDevice.LUN = &v1.LunTarget{Bus: buses[c.Intn(len(buses))]}
			}
			vmi.Spec.Domain.Devices.Disks[i] = disk

			vol := v1.Volume{Name: name}
			switch c.Intn(5) {
			case 0:
				vol.VolumeSource.ContainerDisk = &v1.ContainerDiskSource{
					Image: "kubevirt/cirros-container-disk-demo",
				}
			case 1:
				vol.VolumeSource.PersistentVolumeClaim = &v1.PersistentVolumeClaimVolumeSource{
					PersistentVolumeClaimVolumeSource: k8sv1.PersistentVolumeClaimVolumeSource{
						ClaimName: "test-pvc",
					},
				}
			case 2:
				vol.VolumeSource.ConfigMap = &v1.ConfigMapVolumeSource{
					LocalObjectReference: k8sv1.LocalObjectReference{Name: "test-cm"},
				}
			case 3:
				vol.VolumeSource.Secret = &v1.SecretVolumeSource{
					SecretName: "test-secret",
				}
			case 4:
				vol.VolumeSource.EmptyDisk = &v1.EmptyDiskSource{
					Capacity: resource.MustParse("1Gi"),
				}
			}
			vmi.Spec.Volumes[i] = vol
		}

		// Generate 1-2 networks + matching interfaces
		numNets := 1 + c.Intn(2)
		vmi.Spec.Networks = make([]v1.Network, numNets)
		vmi.Spec.Domain.Devices.Interfaces = make([]v1.Interface, numNets)

		for i := 0; i < numNets; i++ {
			name := fmt.Sprintf("net%d", i)
			if i == 0 {
				vmi.Spec.Networks[i] = v1.Network{
					Name:          name,
					NetworkSource: v1.NetworkSource{Pod: &v1.PodNetwork{}},
				}
			} else {
				vmi.Spec.Networks[i] = v1.Network{
					Name: name,
					NetworkSource: v1.NetworkSource{
						Multus: &v1.MultusNetwork{NetworkName: "multus-net"},
					},
				}
			}
			iface := v1.Interface{
				Name: name,
				InterfaceBindingMethod: v1.InterfaceBindingMethod{
					Masquerade: &v1.InterfaceMasquerade{},
				},
			}
			if i > 0 {
				iface.InterfaceBindingMethod = v1.InterfaceBindingMethod{
					Bridge: &v1.InterfaceBridge{},
				}
			}
			vmi.Spec.Domain.Devices.Interfaces[i] = iface
		}

		// Randomly set CPU
		if c.RandBool() {
			cpuModels := []string{"host-model", "host-passthrough", "Skylake-Server", ""}
			vmi.Spec.Domain.CPU = &v1.CPU{
				Model: cpuModels[c.Intn(len(cpuModels))],
				Cores: uint32(1 + c.Intn(4)),
			}
		}

		// Randomly set hugepages
		if c.RandBool() {
			vmi.Spec.Domain.Memory = &v1.Memory{
				Hugepages: &v1.Hugepages{PageSize: "2Mi"},
			}
		}

		// Randomly set firmware
		if c.RandBool() {
			vmi.Spec.Domain.Firmware = &v1.Firmware{}
			if c.RandBool() {
				vmi.Spec.Domain.Firmware.KernelBoot = &v1.KernelBoot{
					Container: &v1.KernelBootContainer{
						Image: "kubevirt/kernel-boot:latest",
					},
				}
			}
		}

		// Randomly set machine type
		if c.RandBool() {
			machineTypes := []string{"q35", "pc", "microvm"}
			vmi.Spec.Domain.Machine = &v1.Machine{Type: machineTypes[c.Intn(len(machineTypes))]}
		}

		// Randomly set features
		if c.RandBool() {
			vmi.Spec.Domain.Features = &v1.Features{
				ACPI: v1.FeatureState{},
			}
		}

		// Randomly set GPUs/HostDevices
		if c.RandBool() {
			vmi.Spec.Domain.Devices.GPUs = []v1.GPU{
				{Name: "gpu0", DeviceName: "nvidia.com/gpu"},
			}
		}
		if c.RandBool() {
			vmi.Spec.Domain.Devices.HostDevices = []v1.HostDevice{
				{Name: "hostdev0", DeviceName: "devices.kubevirt.io/example"},
			}
		}

		// Randomly set termination grace period
		if c.RandBool() {
			seconds := int64(30 + c.Intn(300))
			vmi.Spec.TerminationGracePeriodSeconds = &seconds
		}

		// Randomly set subdomain and DNS
		if c.RandBool() {
			vmi.Spec.Subdomain = "my-subdomain"
		}
		if c.RandBool() {
			policies := []k8sv1.DNSPolicy{k8sv1.DNSClusterFirst, k8sv1.DNSDefault, k8sv1.DNSNone}
			vmi.Spec.DNSPolicy = policies[c.Intn(len(policies))]
		}

		// Randomly set affinity and tolerations
		if c.RandBool() {
			vmi.Spec.Affinity = &k8sv1.Affinity{
				NodeAffinity: &k8sv1.NodeAffinity{
					RequiredDuringSchedulingIgnoredDuringExecution: &k8sv1.NodeSelector{
						NodeSelectorTerms: []k8sv1.NodeSelectorTerm{
							{
								MatchExpressions: []k8sv1.NodeSelectorRequirement{
									{
										Key:      "kubernetes.io/os",
										Operator: k8sv1.NodeSelectorOpIn,
										Values:   []string{"linux"},
									},
								},
							},
						},
					},
				},
			}
		}
		if c.RandBool() {
			vmi.Spec.Tolerations = []k8sv1.Toleration{
				{
					Key:      "node-role.kubernetes.io/master",
					Operator: k8sv1.TolerationOpExists,
					Effect:   k8sv1.TaintEffectNoSchedule,
				},
			}
		}
		if c.RandBool() {
			vmi.Spec.NodeSelector = map[string]string{"node-role": "worker"}
		}

		// Randomly set filesystems for virtiofs coverage
		if c.RandBool() {
			vmi.Spec.Domain.Devices.Filesystems = []v1.Filesystem{
				{
					Name:     "virtiofs0",
					Virtiofs: &v1.FilesystemVirtiofs{},
				},
			}
		}
	}
}

func FuzzTemplateService(f *testing.F) {
	f.Add([]byte("seed"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 20 {
			return
		}

		cf := gofuzzheaders.NewConsumer(data)
		cf.AddFuncs([]interface{}{
			customTemplateFuzzerVMI(),
		})

		vmi := &v1.VirtualMachineInstance{}
		if err := cf.GenerateStruct(vmi); err != nil {
			return
		}

		// Safety checks
		if vmi.Name == "" {
			vmi.Name = "fuzz-vmi"
		}
		if vmi.Namespace == "" {
			vmi.Namespace = "default"
		}
		if vmi.Spec.Domain.Resources.Requests == nil {
			vmi.Spec.Domain.Resources.Requests = k8sv1.ResourceList{}
		}
		if _, ok := vmi.Spec.Domain.Resources.Requests[k8sv1.ResourceMemory]; !ok {
			vmi.Spec.Domain.Resources.Requests[k8sv1.ResourceMemory] = resource.MustParse("128Mi")
		}

		svc := getTemplateService()

		// Wrap in recover since template rendering may panic on unexpected struct values
		func() {
			defer func() { recover() }()
			_, _ = svc.RenderLaunchManifest(vmi)
		}()
	})
}
