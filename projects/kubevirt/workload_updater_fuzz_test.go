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
	"testing"

	gofuzzheaders "github.com/AdaLogics/go-fuzz-headers"
	"go.uber.org/mock/gomock"
	k8sv1 "k8s.io/api/core/v1"
	extv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"

	virtv1 "kubevirt.io/api/core/v1"
	"kubevirt.io/client-go/kubecli"

	virtconfig "kubevirt.io/kubevirt/pkg/virt-config"
	workloadupdater "kubevirt.io/kubevirt/pkg/virt-controller/watch/workload-updater"
	fuzztestutils "kubevirt.io/kubevirt/pkg/virt-controller/watch/testutils"
)

func FuzzWorkloadUpdateController(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		// Set up the fuzzer with custom functions
		cf := gofuzzheaders.NewConsumer(data)
		cf.AddFuncs([]interface{}{
			fuzztestutils.CustomObjectMetaFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomVMIFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomPodFuzzer(),
			fuzztestutils.CustomVMIMigrationFuzzer(k8sv1.NamespaceDefault),
		})

		// Create a properly configured KubeVirt CR
		kv := &virtv1.KubeVirt{}
		cf.GenerateStruct(kv)

		if kv.Namespace == "" {
			kv.Namespace = k8sv1.NamespaceDefault
		}
		if kv.Name == "" {
			kv.Name = "kubevirt"
		}

		// Set Phase to Deployed so the controller proceeds past initial checks
		kv.Status.Phase = virtv1.KubeVirtPhaseDeployed

		// Set matching deployment IDs so the controller considers it up-to-date
		deploymentID := "test-deployment-id"
		kv.Status.ObservedDeploymentID = deploymentID
		kv.Status.TargetDeploymentID = deploymentID

		// Set WorkloadUpdateMethods so the controller knows how to update VMIs
		var useLiveMigrate bool
		cf.GenerateStruct(&useLiveMigrate)
		if useLiveMigrate {
			kv.Spec.WorkloadUpdateStrategy.WorkloadUpdateMethods = []virtv1.WorkloadUpdateMethod{
				virtv1.WorkloadUpdateMethodLiveMigrate,
				virtv1.WorkloadUpdateMethodEvict,
			}
		} else {
			kv.Spec.WorkloadUpdateStrategy.WorkloadUpdateMethods = []virtv1.WorkloadUpdateMethod{
				virtv1.WorkloadUpdateMethodEvict,
			}
		}

		// Fuzz some VMIs
		var numVMIs int
		cf.GenerateStruct(&numVMIs)
		if numVMIs < 0 {
			numVMIs = -numVMIs
		}
		numVMIs = numVMIs % 10

		vmis := make([]*virtv1.VirtualMachineInstance, 0, numVMIs)
		for i := 0; i < numVMIs; i++ {
			vmi := &virtv1.VirtualMachineInstance{}
			cf.GenerateStruct(vmi)
			if vmi.Namespace == "" {
				vmi.Namespace = kv.Namespace
			}
			if vmi.Name == "" {
				continue
			}

			// Set LauncherContainerImageVersion to mismatch the controller's "test-launcher-image"
			// This triggers the workload update logic
			var setMismatch bool
			cf.GenerateStruct(&setMismatch)
			if setMismatch {
				vmi.Status.LauncherContainerImageVersion = "old-launcher-image"
			}

			// Set VMI as running and migratable for live migration path
			vmi.Status.Phase = virtv1.Running
			if useLiveMigrate {
				vmi.Status.Conditions = append(vmi.Status.Conditions, virtv1.VirtualMachineInstanceCondition{
					Type:   virtv1.VirtualMachineInstanceIsMigratable,
					Status: k8sv1.ConditionTrue,
				})
			}

			vmis = append(vmis, vmi)
		}

		// Fuzz some Pods
		var numPods int
		cf.GenerateStruct(&numPods)
		if numPods < 0 {
			numPods = -numPods
		}
		numPods = numPods % 10

		pods := make([]*k8sv1.Pod, 0, numPods)
		for i := 0; i < numPods; i++ {
			pod := &k8sv1.Pod{}
			cf.GenerateStruct(pod)
			if pod.Namespace == "" {
				pod.Namespace = kv.Namespace
			}
			pods = append(pods, pod)
		}

		// Fuzz some Migrations
		var numMigrations int
		cf.GenerateStruct(&numMigrations)
		if numMigrations < 0 {
			numMigrations = -numMigrations
		}
		numMigrations = numMigrations % 5

		migrations := make([]*virtv1.VirtualMachineInstanceMigration, 0, numMigrations)
		for i := 0; i < numMigrations; i++ {
			migration := &virtv1.VirtualMachineInstanceMigration{}
			cf.GenerateStruct(migration)
			if migration.Namespace == "" {
				migration.Namespace = kv.Namespace
			}
			// Link to a VMI if available
			if len(vmis) > 0 {
				migration.Spec.VMIName = vmis[i%len(vmis)].Name
			}
			migrations = append(migrations, migration)
		}

		// Set up the mock client
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		virtClient := kubecli.NewMockKubevirtClient(ctrl)
		vmiInterface := kubecli.NewMockVirtualMachineInstanceInterface(ctrl)
		migrationInterface := kubecli.NewMockVirtualMachineInstanceMigrationInterface(ctrl)

		virtClient.EXPECT().VirtualMachineInstance(gomock.Any()).Return(vmiInterface).AnyTimes()
		vmiInterface.EXPECT().Delete(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
		vmiInterface.EXPECT().Patch(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(&virtv1.VirtualMachineInstance{}, nil).AnyTimes()

		virtClient.EXPECT().VirtualMachineInstanceMigration(gomock.Any()).Return(migrationInterface).AnyTimes()
		migrationInterface.EXPECT().Create(gomock.Any(), gomock.Any(), gomock.Any()).Return(&virtv1.VirtualMachineInstanceMigration{}, nil).AnyTimes()
		migrationInterface.EXPECT().Delete(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

		// Mock KubeVirt interface for PatchStatus calls
		kvInterface := kubecli.NewMockKubeVirtInterface(ctrl)
		virtClient.EXPECT().KubeVirt(gomock.Any()).Return(kvInterface).AnyTimes()
		kvInterface.EXPECT().PatchStatus(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(kv, nil).AnyTimes()

		// Set up informers
		vmiInformer := cache.NewSharedIndexInformer(nil, &virtv1.VirtualMachineInstance{}, 0, cache.Indexers{
			cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
		})
		podInformer := cache.NewSharedIndexInformer(nil, &k8sv1.Pod{}, 0, cache.Indexers{
			cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
		})
		migrationInformer := cache.NewSharedIndexInformer(nil, &virtv1.VirtualMachineInstanceMigration{}, 0, cache.Indexers{
			cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
		})
		kubeVirtInformer := cache.NewSharedIndexInformer(nil, &virtv1.KubeVirt{}, 0, cache.Indexers{
			cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
		})

		// Add objects to stores
		if err := kubeVirtInformer.GetStore().Add(kv); err != nil {
			return
		}

		for _, vmi := range vmis {
			if err := vmiInformer.GetStore().Add(vmi); err != nil {
				continue
			}
		}

		for _, pod := range pods {
			if err := podInformer.GetStore().Add(pod); err != nil {
				continue
			}
		}

		for _, migration := range migrations {
			if err := migrationInformer.GetStore().Add(migration); err != nil {
				continue
			}
		}

		// Create cluster config - use a simple approach
		crdInformer := cache.NewSharedIndexInformer(nil, &extv1.CustomResourceDefinition{}, 0, cache.Indexers{})
		clusterConfig, _ := virtconfig.NewClusterConfig(crdInformer, kubeVirtInformer, k8sv1.NamespaceDefault)

		// Create the controller
		recorder := record.NewFakeRecorder(100)
		controller, err := workloadupdater.NewWorkloadUpdateController(
			"test-launcher-image",
			vmiInformer,
			podInformer,
			migrationInformer,
			kubeVirtInformer,
			recorder,
			virtClient,
			clusterConfig,
		)
		if err != nil {
			return
		}
		// Shut down the queue when done to prevent goroutine leaks
		defer workloadupdater.ShutdownCtrlQueue(controller)

		// Add a key for the KubeVirt CR to the queue using the utility
		key, err := cache.MetaNamespaceKeyFunc(kv)
		if err != nil {
			return
		}
		workloadupdater.AddToQueue(controller, key)

		// Execute the reconciliation
		_ = controller.Execute()
	})
}
