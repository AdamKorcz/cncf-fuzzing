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
	"bufio"
	"bytes"
	"context"
	"testing"

	gofuzzheaders "github.com/AdaLogics/go-fuzz-headers"
	"go.uber.org/mock/gomock"
	k8sv1 "k8s.io/api/core/v1"
	resourcev1beta1 "k8s.io/api/resource/v1beta1"
	extv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
	framework "k8s.io/client-go/tools/cache/testing"
	"k8s.io/client-go/tools/record"
	v1 "kubevirt.io/api/core/v1"
	"kubevirt.io/client-go/kubecli"
	kubevirtfake "kubevirt.io/client-go/kubevirt/fake"
	"kubevirt.io/client-go/log"

	virtconfig "kubevirt.io/kubevirt/pkg/virt-config"

	"kubevirt.io/kubevirt/pkg/testutils"
	"kubevirt.io/kubevirt/pkg/virt-controller/watch/dra"
	fuzztestutils "kubevirt.io/kubevirt/pkg/virt-controller/watch/testutils"
)

var (
	maxResources      = 3
	kvObjectNamespace = "kubevirt"
	kvObjectName      = "kubevirt"
)

func NewFakeClusterConfigUsingKVWithDRA(kv *v1.KubeVirt) (*virtconfig.ClusterConfig, cache.SharedIndexInformer, cache.SharedIndexInformer, cache.Store, *framework.FakeControllerSource, *framework.FakeControllerSource) {
	kv.ResourceVersion = rand.String(10)
	kv.Status.Phase = "Deployed"
	crdInformer, cs1 := testutils.NewFakeInformerFor(&extv1.CustomResourceDefinition{})
	kubeVirtInformer, cs2 := testutils.NewFakeInformerFor(&v1.KubeVirt{})

	kubeVirtInformer.GetStore().Add(kv)

	cfg, _ := virtconfig.NewClusterConfig(crdInformer, kubeVirtInformer, kvObjectNamespace)
	return cfg, crdInformer, kubeVirtInformer, kubeVirtInformer.GetStore(), cs1, cs2
}

// FuzzDRAExecute fuzzes the DRA Status Controller Execute method
func FuzzDRAExecute(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte,
		numberOfVMIs,
		_ /* numberOfPods - one pod per VMI */,
		numberOfResourceClaims,
		numberOfResourceSlices uint8) {

		// Create fuzzer with custom functions for valid K8s objects
		cf := gofuzzheaders.NewConsumer(data)
		cf.AddFuncs([]interface{}{
			fuzztestutils.CustomObjectMetaFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomVMIFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomPodFuzzer(),
		})

		vmis := make([]*v1.VirtualMachineInstance, 0)
		for _ = range int(numberOfVMIs) % maxResources {
			vmi := &v1.VirtualMachineInstance{}
			cf.GenerateStruct(vmi)

			// Ensure metadata is set
			if vmi.Name == "" {
				vmi.Name = "vmi-" + rand.String(5)
			}
			if vmi.Namespace == "" {
				vmi.Namespace = k8sv1.NamespaceDefault
			}
			if vmi.UID == "" {
				vmi.UID = types.UID(rand.String(10))
			}

			// Set VMI as running so the controller processes it
			vmi.Status.Phase = v1.Running

			// Add DRA GPU/host device configuration
			// For IsGPUDRA() to return true: DeviceName must be "" and ClaimRequest must be non-nil
			var addGPU, addHostDevice bool
			cf.GenerateStruct(&addGPU)
			cf.GenerateStruct(&addHostDevice)

			claimName := "gpu-claim-" + rand.String(3)
			requestName := "gpu-request-" + rand.String(3)
			if addGPU {
				gpu := v1.GPU{
					Name:       "gpu-" + rand.String(3),
					DeviceName: "", // Must be empty for IsGPUDRA
					ClaimRequest: &v1.ClaimRequest{
						ClaimName:   &claimName,
						RequestName: &requestName,
					},
				}
				vmi.Spec.Domain.Devices.GPUs = append(vmi.Spec.Domain.Devices.GPUs, gpu)
			}

			hostClaimName := "hostdev-claim-" + rand.String(3)
			hostRequestName := "hostdev-request-" + rand.String(3)
			if addHostDevice {
				hostDevice := v1.HostDevice{
					Name:       "hostdev-" + rand.String(3),
					DeviceName: "", // Must be empty for IsHostDeviceDRA
					ClaimRequest: &v1.ClaimRequest{
						ClaimName:   &hostClaimName,
						RequestName: &hostRequestName,
					},
				}
				vmi.Spec.Domain.Devices.HostDevices = append(vmi.Spec.Domain.Devices.HostDevices, hostDevice)
			}

			vmis = append(vmis, vmi)
		}

		// Create one pod per VMI with proper DRA wiring
		pods := make([]*k8sv1.Pod, 0)
		for i, vmi := range vmis {
			pod := &k8sv1.Pod{}
			cf.GenerateStruct(pod)

			pod.Name = "virt-launcher-" + rand.String(5)
			pod.Namespace = vmi.Namespace
			pod.OwnerReferences = []metav1.OwnerReference{
				*metav1.NewControllerRef(vmi, v1.VirtualMachineInstanceGroupVersionKind),
			}
			if pod.Labels == nil {
				pod.Labels = make(map[string]string)
			}
			pod.Labels[v1.CreatedByLabel] = string(vmi.UID)
			pod.Labels[v1.AppLabel] = "virt-launcher"
			pod.Spec.NodeName = "node-" + rand.String(3)
			pod.Status.Phase = k8sv1.PodRunning
			_ = i

			// Set up ResourceClaims and matching ResourceClaimStatuses
			// so isPodResourceClaimStatusFilled() returns true
			var claims []k8sv1.PodResourceClaim
			var claimStatuses []k8sv1.PodResourceClaimStatus
			for _, gpu := range vmi.Spec.Domain.Devices.GPUs {
				if gpu.ClaimRequest != nil && gpu.ClaimName != nil {
					rcName := *gpu.ClaimName
					claims = append(claims, k8sv1.PodResourceClaim{
						Name:              rcName,
						ResourceClaimName: &rcName,
					})
					claimStatuses = append(claimStatuses, k8sv1.PodResourceClaimStatus{
						Name:              rcName,
						ResourceClaimName: &rcName,
					})
				}
			}
			for _, hd := range vmi.Spec.Domain.Devices.HostDevices {
				if hd.ClaimRequest != nil && hd.ClaimName != nil {
					rcName := *hd.ClaimName
					claims = append(claims, k8sv1.PodResourceClaim{
						Name:              rcName,
						ResourceClaimName: &rcName,
					})
					claimStatuses = append(claimStatuses, k8sv1.PodResourceClaimStatus{
						Name:              rcName,
						ResourceClaimName: &rcName,
					})
				}
			}
			pod.Spec.ResourceClaims = claims
			pod.Status.ResourceClaimStatuses = claimStatuses

			pods = append(pods, pod)
		}

		resourceClaims := make([]*resourcev1beta1.ResourceClaim, 0)
		for _ = range int(numberOfResourceClaims) % maxResources {
			claim := &resourcev1beta1.ResourceClaim{}
			cf.GenerateStruct(claim)

			// Ensure metadata
			if claim.Name == "" {
				claim.Name = "claim-" + rand.String(5)
			}
			if claim.Namespace == "" {
				claim.Namespace = k8sv1.NamespaceDefault
			}

			resourceClaims = append(resourceClaims, claim)
		}

		resourceSlices := make([]*resourcev1beta1.ResourceSlice, 0)
		for _ = range int(numberOfResourceSlices) % maxResources {
			slice := &resourcev1beta1.ResourceSlice{}
			cf.GenerateStruct(slice)

			// Ensure metadata (ResourceSlice is cluster-scoped)
			if slice.Name == "" {
				slice.Name = "slice-" + rand.String(5)
			}

			// Set NodeName so DRA can match slices to pods
			if len(pods) > 0 {
				idx := len(resourceSlices) % len(pods)
				slice.Spec.NodeName = pods[idx].Spec.NodeName
			}

			resourceSlices = append(resourceSlices, slice)
		}

		// ignore logs
		var b bytes.Buffer
		log.Log.SetIOWriter(bufio.NewWriter(&b))

		virtClient := kubecli.NewMockKubevirtClient(gomock.NewController(t))
		virtClientset := kubevirtfake.NewSimpleClientset()

		vmiInformer, vmiCs := testutils.NewFakeInformerFor(&v1.VirtualMachineInstance{})
		podInformer, podCs := testutils.NewFakeInformerFor(&k8sv1.Pod{})
		resourceClaimInformer, rcCs := testutils.NewFakeInformerFor(&resourcev1beta1.ResourceClaim{})
		resourceSliceInformer, rsCs := testutils.NewFakeInformerFor(&resourcev1beta1.ResourceSlice{})
		defer vmiCs.Shutdown()
		defer podCs.Shutdown()
		defer rcCs.Shutdown()
		defer rsCs.Shutdown()

		recorder := record.NewFakeRecorder(100)
		recorder.IncludeObject = true

		// Create KubeVirt CR with DRA gates enabled
		kv := &v1.KubeVirt{
			ObjectMeta: metav1.ObjectMeta{
				Name:      kvObjectName,
				Namespace: kvObjectNamespace,
			},
			Spec: v1.KubeVirtSpec{
				Configuration: v1.KubeVirtConfiguration{
					DeveloperConfiguration: &v1.DeveloperConfiguration{
						FeatureGates: []string{"GPUsWithDRA", "HostDevicesWithDRA"},
					},
				},
			},
			Status: v1.KubeVirtStatus{
				Phase: "Deployed",
			},
		}

		config, crdInformer, _, kubeVirtInformerStore, cs1, cs2 := NewFakeClusterConfigUsingKVWithDRA(kv)
		defer cs1.Shutdown()
		defer cs2.Shutdown()
		defer kubeVirtInformerStore.Delete(kv)
		defer func() {
			for _, obj := range crdInformer.GetStore().List() {
				err := crdInformer.GetStore().Delete(obj)
				if err != nil {
					panic(err)
				}
			}
		}()

		controller, err := dra.NewDRAStatusController(
			config,
			vmiInformer,
			podInformer,
			resourceClaimInformer,
			resourceSliceInformer,
			recorder,
			virtClient,
		)
		if err != nil || controller == nil {
			return
		}
		// Shut down the workqueue goroutine to prevent OOM from goroutine accumulation
		defer dra.ShutdownControllerQueue(controller)

		// Set up mock client
		kubeClient := fake.NewSimpleClientset()
		virtClient.EXPECT().VirtualMachineInstance(gomock.Any()).Return(virtClientset.KubevirtV1().VirtualMachineInstances(k8sv1.NamespaceDefault)).AnyTimes()
		virtClient.EXPECT().CoreV1().Return(kubeClient.CoreV1()).AnyTimes()

		// Always add VMIs to both store and queue (Execute gets key from queue, looks up in store)
		for _, vmi := range vmis {
			if len(vmi.Annotations) == 0 {
				vmi.Annotations = nil
			}
			if len(vmi.Labels) == 0 {
				vmi.Labels = nil
			}

			vmiInformer.GetStore().Add(vmi)
			key, err := cache.MetaNamespaceKeyFunc(vmi)
			if err != nil {
				continue
			}
			dra.AddToQueue(controller, key)

			var create bool
			cf.GenerateStruct(&create)
			if create {
				virtClientset.KubevirtV1().VirtualMachineInstances(vmi.Namespace).Create(context.Background(), vmi, metav1.CreateOptions{})
			}
		}

		// Always add pods to store (execute() needs CurrentVMIPod to find them)
		for _, pod := range pods {
			podInformer.GetIndexer().Add(pod)
		}

		for _, claim := range resourceClaims {
			resourceClaimInformer.GetStore().Add(claim)
		}

		for _, slice := range resourceSlices {
			resourceSliceInformer.GetIndexer().Add(slice)
		}

		// Skip if no VMIs were queued
		if len(vmis) == 0 {
			return
		}

		// Run the controller Execute method
		controller.Execute()
	})
}
