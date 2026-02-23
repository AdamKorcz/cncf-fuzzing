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
	"testing"

	gofuzzheaders "github.com/AdaLogics/go-fuzz-headers"
	"go.uber.org/mock/gomock"
	appsv1 "k8s.io/api/apps/v1"
	k8sv1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/rand"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8sTesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
	v1 "kubevirt.io/api/core/v1"
	poolv1 "kubevirt.io/api/pool/v1beta1"
	"kubevirt.io/client-go/kubecli"
	kubevirtfake "kubevirt.io/client-go/kubevirt/fake"
	cdiv1 "kubevirt.io/containerized-data-importer-api/pkg/apis/core/v1beta1"

	virtcontroller "kubevirt.io/kubevirt/pkg/controller"
	"kubevirt.io/kubevirt/pkg/testutils"
	"kubevirt.io/kubevirt/pkg/virt-controller/watch/pool"
	fuzztestutils "kubevirt.io/kubevirt/pkg/virt-controller/watch/testutils"
)

var (
	maxResources = 3
)

// FuzzPoolExecute adds random resources to the context
// and then runs the controller.
func FuzzPoolExecute(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte, numberOfCRs, numberOfVMs uint8) {
		// Create go-fuzz-headers consumer with custom functions
		cf := gofuzzheaders.NewConsumer(data)
		cf.AddFuncs([]interface{}{
			fuzztestutils.CustomObjectMetaFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomVMFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomVMIFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomVMPoolFuzzer(k8sv1.NamespaceDefault),
		})

		// Create pools first so we can wire VMs to them
		vmPools := make([]*poolv1.VirtualMachinePool, 0)
		for _ = range int(numberOfVMs) % maxResources {
			vmPool := &poolv1.VirtualMachinePool{}
			if err := cf.GenerateStruct(vmPool); err != nil {
				continue
			}
			if vmPool == nil {
				continue
			}
			if vmPool.Name == "" {
				vmPool.Name = fmt.Sprintf("pool-%d", len(vmPools))
			}
			if vmPool.Namespace == "" {
				vmPool.Namespace = k8sv1.NamespaceDefault
			}
			if vmPool.UID == "" {
				vmPool.UID = types.UID(rand.String(10))
			}

			// Set up selector that matches a known label
			selectorLabel := fmt.Sprintf("pool-%s", vmPool.Name)
			vmPool.Spec.Selector = &metav1.LabelSelector{
				MatchLabels: map[string]string{
					"kubevirt.io/vmpool": selectorLabel,
				},
			}

			// Set template labels to match the selector
			if vmPool.Spec.VirtualMachineTemplate.ObjectMeta.Labels == nil {
				vmPool.Spec.VirtualMachineTemplate.ObjectMeta.Labels = make(map[string]string)
			}
			vmPool.Spec.VirtualMachineTemplate.ObjectMeta.Labels["kubevirt.io/vmpool"] = selectorLabel

			vmPools = append(vmPools, vmPool)
		}

		crs := make([]*appsv1.ControllerRevision, 0)
		for _ = range int(numberOfCRs) % maxResources {
			cr := &appsv1.ControllerRevision{
				ObjectMeta: metav1.ObjectMeta{
					Name:      fmt.Sprintf("cr-%d", len(crs)),
					Namespace: k8sv1.NamespaceDefault,
				},
				Revision: int64(1 + len(crs)),
			}
			// Link CR to a pool via OwnerReference
			if len(vmPools) > 0 {
				pool := vmPools[len(crs)%len(vmPools)]
				cr.OwnerReferences = []metav1.OwnerReference{
					{
						APIVersion: poolv1.SchemeGroupVersion.String(),
						Kind:       "VirtualMachinePool",
						Name:       pool.Name,
						UID:        pool.UID,
						Controller: func() *bool { b := true; return &b }(),
					},
				}
			}
			crs = append(crs, cr)
		}

		vms := make([]*v1.VirtualMachine, 0)
		for _ = range int(numberOfVMs) % maxResources {
			vm := &v1.VirtualMachine{}
			if err := cf.GenerateStruct(vm); err != nil {
				continue
			}
			if vm == nil {
				continue
			}
			if vm.Name == "" {
				vm.Name = fmt.Sprintf("vm-%d", len(vms))
			}
			if vm.Namespace == "" {
				vm.Namespace = k8sv1.NamespaceDefault
			}

			// Link VM to a pool via OwnerReference and labels
			if len(vmPools) > 0 {
				pool := vmPools[len(vms)%len(vmPools)]
				selectorLabel := fmt.Sprintf("pool-%s", pool.Name)

				vm.OwnerReferences = []metav1.OwnerReference{
					{
						APIVersion: poolv1.SchemeGroupVersion.String(),
						Kind:       "VirtualMachinePool",
						Name:       pool.Name,
						UID:        pool.UID,
						Controller: func() *bool { b := true; return &b }(),
					},
				}
				if vm.Labels == nil {
					vm.Labels = make(map[string]string)
				}
				vm.Labels["kubevirt.io/vmpool"] = selectorLabel
				// Set revision name label
				revisionName := fmt.Sprintf("%s-0", pool.Name)
				vm.Labels[v1.VirtualMachinePoolRevisionName] = revisionName
			}

			vms = append(vms, vm)
		}

		vmis := make([]*v1.VirtualMachineInstance, 0)
		for _ = range int(numberOfVMs) % maxResources {
			vmi := &v1.VirtualMachineInstance{}
			if err := cf.GenerateStruct(vmi); err != nil {
				continue
			}
			if vmi == nil {
				continue
			}
			vmis = append(vmis, vmi)
		}

		// There is no point in continuing
		// if we have not created any resources.
		if len(vms)+len(vmis)+len(vmPools) < 3 {
			return
		}

		virtClient := kubecli.NewMockKubevirtClient(gomock.NewController(t))

		vmiInformer, vmiCs := testutils.NewFakeInformerFor(&v1.VirtualMachineInstance{})
		defer vmiCs.Shutdown()
		vmInformer, vmCs := testutils.NewFakeInformerFor(&v1.VirtualMachine{})
		defer vmCs.Shutdown()
		poolInformer, poolCs := testutils.NewFakeInformerFor(&poolv1.VirtualMachinePool{})
		defer poolCs.Shutdown()
		pvcInformer, pvcCs := testutils.NewFakeInformerFor(&k8sv1.PersistentVolumeClaim{})
		defer pvcCs.Shutdown()
		dvInformer, dvCs := testutils.NewFakeInformerFor(&cdiv1.DataVolume{})
		defer dvCs.Shutdown()
		recorder := record.NewFakeRecorder(100)
		recorder.IncludeObject = true

		crInformer, crCs := testutils.NewFakeInformerWithIndexersFor(&appsv1.ControllerRevision{}, cache.Indexers{
			"vmpool": func(obj interface{}) ([]string, error) {
				cr := obj.(*appsv1.ControllerRevision)
				for _, ref := range cr.OwnerReferences {
					if ref.Kind == "VirtualMachinePool" {
						return []string{string(ref.UID)}, nil
					}
				}
				return nil, nil
			},
		})
		defer crCs.Shutdown()

		controller, _ := pool.NewController(virtClient,
			vmiInformer,
			vmInformer,
			poolInformer,
			pvcInformer,
			dvInformer,
			crInformer,
			recorder,
			uint(10))
		
		// Check if controller is nil before proceeding
		if controller == nil {
			return
		}
		
		fakeVirtClient := kubevirtfake.NewSimpleClientset()

		// Replace queue with mock BEFORE adding items or shutting down.
		// The mock wraps the original queue - Add() delegates to it, Get() reads from it.
		// Do NOT shut down the original queue before Execute(), as ShutDown() causes
		// Add() to silently drop items and Get() to return quit=true.
		mockQueue := testutils.NewMockWorkQueue(pool.GetQueue(controller))
		pool.SetQueue(controller, mockQueue)
		// Shut down the queue after Execute() completes to clean up goroutines
		defer pool.ShutdownCtrlQueue(controller)

		// Add the resources to the context
		for _, cr := range crs {
			if cr == nil {
				continue
			}
			crInformer.GetIndexer().Add(cr)
			key, err := virtcontroller.KeyFunc(cr)
			if err != nil || key == "" {
				continue // Skip bad keys, don't abort
			}
			mockQueue.Add(key)
		}

		for _, vm := range vms {
			if vm == nil {
				continue
			}
			vmInformer.GetIndexer().Add(vm)
			key, err := virtcontroller.KeyFunc(vm)
			if err != nil || key == "" {
				continue // Skip bad keys, don't abort
			}
			mockQueue.Add(key)
		}

		for _, vmi := range vmis {
			if vmi == nil {
				continue
			}
			vmiInformer.GetStore().Add(vmi)
			key, err := virtcontroller.KeyFunc(vmi)
			if err != nil || key == "" {
				continue // Skip bad keys, don't abort
			}
			mockQueue.Add(key)
		}

		for _, vmPool := range vmPools {
			if vmPool == nil {
				continue
			}
			poolInformer.GetIndexer().Add(vmPool)
			key, err := virtcontroller.KeyFunc(vmPool)
			if err != nil || key == "" {
				continue // Skip bad keys, don't abort
			}
			mockQueue.Add(key)
		}

		if mockQueue.Len() == 0 {
			return
		}

		// Set up mock client
		virtClient.EXPECT().VirtualMachineInstance(gomock.Any()).Return(fakeVirtClient.KubevirtV1().VirtualMachineInstances(metav1.NamespaceDefault)).AnyTimes()
		virtClient.EXPECT().VirtualMachine(gomock.Any()).Return(fakeVirtClient.KubevirtV1().VirtualMachines(metav1.NamespaceDefault)).AnyTimes()
		virtClient.EXPECT().VirtualMachinePool(gomock.Any()).Return(fakeVirtClient.PoolV1beta1().VirtualMachinePools(metav1.NamespaceDefault)).AnyTimes()
		fakeVirtClient.Fake.PrependReactor("*", "*", func(action k8sTesting.Action) (handled bool, obj runtime.Object, err error) {
			return true, nil, nil
		})

		k8sClient := k8sfake.NewSimpleClientset()
		k8sClient.Fake.PrependReactor("*", "*", func(action k8sTesting.Action) (handled bool, obj runtime.Object, err error) {
			return true, nil, nil
		})
		virtClient.EXPECT().AppsV1().Return(k8sClient.AppsV1()).AnyTimes()

		// Run the controller
		_ = controller.Execute()
	})
}
