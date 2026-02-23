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
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/emicklei/go-restful/v3"
	"go.uber.org/mock/gomock"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	v1 "kubevirt.io/api/core/v1"
	"kubevirt.io/client-go/kubecli"

	"kubevirt.io/kubevirt/pkg/pointer"
	"kubevirt.io/kubevirt/pkg/testutils"
	"kubevirt.io/kubevirt/pkg/virt-api/rest"
)

func FuzzSubresourceHandlers(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{1, 1, 3, 0, '{', '}'})
	f.Add([]byte{2, 2, 0, 1, '{', '"', 'p', 'a', 'u', 's', 'e', 'd', '"', ':', 't', 'r', 'u', 'e', '}'})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 4 {
			return
		}

		// Consume configuration bytes from data
		handlerType := data[0]
		runStrategyIdx := data[1]
		vmiPhaseIdx := data[2]
		configByte := data[3]
		vmiNotFound := configByte&1 != 0
		body := data[4:]

		if len(body) > 4096 {
			return
		}

		ctrl := gomock.NewController(t)

		virtClient := kubecli.NewMockKubevirtClient(ctrl)
		vmInterface := kubecli.NewMockVirtualMachineInterface(ctrl)
		vmiInterface := kubecli.NewMockVirtualMachineInstanceInterface(ctrl)
		migrationInterface := kubecli.NewMockVirtualMachineInstanceMigrationInterface(ctrl)

		// Fuzz-vary RunStrategy
		runStrategies := []v1.VirtualMachineRunStrategy{
			v1.RunStrategyAlways,
			v1.RunStrategyHalted,
			v1.RunStrategyManual,
			v1.RunStrategyRerunOnFailure,
			v1.RunStrategyOnce,
		}
		runStrategy := runStrategies[int(runStrategyIdx)%len(runStrategies)]

		// Fuzz-vary VMI phase
		vmiPhases := []v1.VirtualMachineInstancePhase{
			v1.Pending,
			v1.Scheduling,
			v1.Scheduled,
			v1.Running,
			v1.Succeeded,
			v1.Failed,
		}
		vmiPhase := vmiPhases[int(vmiPhaseIdx)%len(vmiPhases)]

		// Build VM with fuzz-varied RunStrategy and hotpluggable volume
		vm := &v1.VirtualMachine{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-vm",
				Namespace: "default",
				UID:       "vm-uid-123",
			},
			Spec: v1.VirtualMachineSpec{
				RunStrategy: &runStrategy,
				Template: &v1.VirtualMachineInstanceTemplateSpec{
					Spec: v1.VirtualMachineInstanceSpec{
						Domain: v1.DomainSpec{
							Devices: v1.Devices{
								Disks: []v1.Disk{
									{
										Name: "rootdisk",
										DiskDevice: v1.DiskDevice{
											Disk: &v1.DiskTarget{Bus: v1.DiskBusVirtio},
										},
									},
								},
							},
						},
						Volumes: []v1.Volume{
							{
								Name: "rootdisk",
								VolumeSource: v1.VolumeSource{
									ContainerDisk: &v1.ContainerDiskSource{
										Image: "kubevirt/cirros-container-disk-demo",
									},
								},
							},
							{
								Name: "hotplug-vol",
								VolumeSource: v1.VolumeSource{
									DataVolume: &v1.DataVolumeSource{
										Name:         "test-dv",
										Hotpluggable: true,
									},
								},
							},
						},
					},
				},
			},
			Status: v1.VirtualMachineStatus{
				VolumeRequests: []v1.VirtualMachineVolumeRequest{},
			},
		}

		// Build VMI with fuzz-varied phase
		vmi := &v1.VirtualMachineInstance{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-vm",
				Namespace: "default",
				UID:       "test-uid-123",
			},
			Spec: v1.VirtualMachineInstanceSpec{
				TerminationGracePeriodSeconds: pointer.P(int64(30)),
				Domain: v1.DomainSpec{
					Devices: v1.Devices{
						Disks: []v1.Disk{
							{
								Name: "rootdisk",
								DiskDevice: v1.DiskDevice{
									Disk: &v1.DiskTarget{Bus: v1.DiskBusVirtio},
								},
							},
						},
					},
				},
				Volumes: []v1.Volume{
					{
						Name: "rootdisk",
						VolumeSource: v1.VolumeSource{
							ContainerDisk: &v1.ContainerDiskSource{
								Image: "kubevirt/cirros-container-disk-demo",
							},
						},
					},
				},
			},
			Status: v1.VirtualMachineInstanceStatus{
				Phase:    vmiPhase,
				NodeName: "test-node",
				VolumeStatus: []v1.VolumeStatus{
					{Name: "rootdisk", Phase: v1.VolumeReady},
				},
			},
		}

		// Wire up mock expectations
		virtClient.EXPECT().VirtualMachine(gomock.Any()).Return(vmInterface).AnyTimes()
		virtClient.EXPECT().VirtualMachineInstance(gomock.Any()).Return(vmiInterface).AnyTimes()
		virtClient.EXPECT().VirtualMachineInstanceMigration(gomock.Any()).Return(migrationInterface).AnyTimes()

		vmInterface.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any()).Return(vm, nil).AnyTimes()

		// Fuzz-vary VMI existence
		if vmiNotFound {
			notFoundErr := k8serrors.NewNotFound(schema.GroupResource{Group: "kubevirt.io", Resource: "virtualmachineinstances"}, "test-vm")
			vmiInterface.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, notFoundErr).AnyTimes()
		} else {
			vmiInterface.EXPECT().Get(gomock.Any(), gomock.Any(), gomock.Any()).Return(vmi, nil).AnyTimes()
		}

		vmInterface.EXPECT().Patch(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(vm, nil).AnyTimes()
		vmInterface.EXPECT().PatchStatus(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(vm, nil).AnyTimes()
		vmiInterface.EXPECT().Patch(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(vmi, nil).AnyTimes()
		migrationInterface.EXPECT().Create(gomock.Any(), gomock.Any(), gomock.Any()).Return(&v1.VirtualMachineInstanceMigration{}, nil).AnyTimes()

		// Create cluster config with HotplugVolumes feature gate
		clusterConfig, _, _ := testutils.NewFakeClusterConfigUsingKVConfig(&v1.KubeVirtConfiguration{
			DeveloperConfiguration: &v1.DeveloperConfiguration{
				FeatureGates: []string{"HotplugVolumes"},
			},
		})

		app := rest.NewSubresourceAPIApp(virtClient, 8186, nil, clusterConfig)

		// Build go-restful request
		httpReq, err := http.NewRequest("POST", "/", bytes.NewReader(body))
		if err != nil {
			return
		}
		httpReq.Header.Set("Content-Type", "application/json")

		req := restful.NewRequest(httpReq)
		req.PathParameters()["name"] = "test-vm"
		req.PathParameters()["namespace"] = "default"

		recorder := httptest.NewRecorder()
		resp := restful.NewResponse(recorder)

		// Set body for handlers that read it
		httpReq.Body = io.NopCloser(bytes.NewReader(body))

		switch int(handlerType) % 7 {
		case 0:
			app.StartVMRequestHandler(req, resp)
		case 1:
			app.StopVMRequestHandler(req, resp)
		case 2:
			app.RestartVMRequestHandler(req, resp)
		case 3:
			app.MigrateVMRequestHandler(req, resp)
		case 4:
			app.VMAddVolumeRequestHandler(req, resp)
		case 5:
			app.VMRemoveVolumeRequestHandler(req, resp)
		case 6:
			app.ExpandSpecRequestHandler(req, resp)
		}
	})
}
