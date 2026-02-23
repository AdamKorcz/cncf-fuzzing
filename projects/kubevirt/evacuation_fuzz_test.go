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
	stdruntime "runtime"
	"testing"

	gofuzzheaders "github.com/AdaLogics/go-fuzz-headers"
	"go.uber.org/mock/gomock"
	k8sv1 "k8s.io/api/core/v1"
	extv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/client-go/kubernetes/fake"
	k8sTesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	framework "k8s.io/client-go/tools/cache/testing"
	"k8s.io/client-go/tools/record"
	v1 "kubevirt.io/api/core/v1"
	"kubevirt.io/client-go/kubecli"
	kubevirtfake "kubevirt.io/client-go/kubevirt/fake"

	virtconfig "kubevirt.io/kubevirt/pkg/virt-config"
	"kubevirt.io/kubevirt/pkg/virt-controller/watch/drain/evacuation"
	fuzztestutils "kubevirt.io/kubevirt/pkg/virt-controller/watch/testutils"

	"kubevirt.io/kubevirt/pkg/testutils"
)

var (
	maxResources      = 4
	kvObjectNamespace = "kubevirt"
	kvObjectName      = "kubevirt"
)

func NewFakeClusterConfigUsingKV(kv *v1.KubeVirt) (*virtconfig.ClusterConfig, cache.SharedIndexInformer, cache.Store, *framework.FakeControllerSource, *framework.FakeControllerSource) {
	return NewFakeClusterConfigUsingKVWithCPUArch(kv, stdruntime.GOARCH)
}

func NewFakeClusterConfigUsingKVWithCPUArch(kv *v1.KubeVirt, CPUArch string) (*virtconfig.ClusterConfig, cache.SharedIndexInformer, cache.Store, *framework.FakeControllerSource, *framework.FakeControllerSource) {
	kv.ResourceVersion = rand.String(10)
	kv.Status.Phase = "Deployed"
	crdInformer, cs1 := testutils.NewFakeInformerFor(&extv1.CustomResourceDefinition{})
	kubeVirtInformer, cs2 := testutils.NewFakeInformerFor(&v1.KubeVirt{})

	kubeVirtInformer.GetStore().Add(kv)

	AddDataVolumeAPI(crdInformer)
	cfg, _ := virtconfig.NewClusterConfigWithCPUArch(crdInformer, kubeVirtInformer, kvObjectNamespace, CPUArch)
	return cfg, crdInformer, kubeVirtInformer.GetStore(), cs1, cs2
}

func AddDataVolumeAPI(crdInformer cache.SharedIndexInformer) {
	crdInformer.GetStore().Add(&extv1.CustomResourceDefinition{
		Spec: extv1.CustomResourceDefinitionSpec{
			Names: extv1.CustomResourceDefinitionNames{
				Kind: "DataVolume",
			},
		},
	})
}

func NewFakeClusterConfigUsingKVConfig(kv *v1.KubeVirt) (*virtconfig.ClusterConfig, cache.SharedIndexInformer, cache.Store, *framework.FakeControllerSource, *framework.FakeControllerSource) {
	return NewFakeClusterConfigUsingKV(kv)
}

// FuzzEvacuationExecute adds random resources to the context
// and then runs the controller.
func FuzzEvacuationExecute(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte,
		numberOfVMIs,
		numberOfNodes,
		numberOfPods,
		numberOfMigrations uint8) {
		
		// Create fuzzer with custom functions for valid K8s objects
		cf := gofuzzheaders.NewConsumer(data)
		cf.AddFuncs([]interface{}{
			fuzztestutils.CustomObjectMetaFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomVMIFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomNodeWithTaintsFuzzer(),
			fuzztestutils.CustomPodFuzzer(),
			fuzztestutils.CustomVMIMigrationFuzzer(k8sv1.NamespaceDefault),
		})

		// Pick eviction strategy from fuzz data
		evictionStrategies := []v1.EvictionStrategy{
			v1.EvictionStrategyLiveMigrate,
			v1.EvictionStrategyLiveMigrateIfPossible,
			v1.EvictionStrategyNone,
			v1.EvictionStrategyExternal,
		}
		var stratIdx uint8
		cf.GenerateStruct(&stratIdx)
		evictionStrategy := evictionStrategies[int(stratIdx)%len(evictionStrategies)]

		nodes := make([]*k8sv1.Node, 0)
		for _ = range int(numberOfNodes) % maxResources {
			node := &k8sv1.Node{}
			cf.GenerateStruct(node)
			if node.Name == "" {
				node.Name = "node-" + rand.String(5)
			}

			// Add drain taint to trigger evacuation logic
			var addDrainTaint bool
			cf.GenerateStruct(&addDrainTaint)
			if addDrainTaint {
				node.Spec.Taints = append(node.Spec.Taints, k8sv1.Taint{
					Key:    "kubevirt.io/drain",
					Effect: k8sv1.TaintEffectNoSchedule,
				})
			}
			nodes = append(nodes, node)
		}

		vmis := make([]*v1.VirtualMachineInstance, 0)
		for _ = range int(numberOfVMIs) % maxResources {
			vmi := &v1.VirtualMachineInstance{}
			cf.GenerateStruct(vmi)

			if vmi.Name == "" {
				vmi.Name = "vmi-" + rand.String(5)
			}
			if vmi.Namespace == "" {
				vmi.Namespace = k8sv1.NamespaceDefault
			}
			if vmi.UID == "" {
				vmi.UID = types.UID(rand.String(10))
			}

			// Assign VMI to a node
			if len(nodes) > 0 {
				vmi.Status.NodeName = nodes[len(vmis)%len(nodes)].Name
			}

			// Set eviction strategy so evacuation controller knows what to do
			vmi.Spec.EvictionStrategy = &evictionStrategy

			// Set VMI as running and migratable
			vmi.Status.Phase = v1.Running
			vmi.Status.Conditions = append(vmi.Status.Conditions, v1.VirtualMachineInstanceCondition{
				Type:   v1.VirtualMachineInstanceIsMigratable,
				Status: k8sv1.ConditionTrue,
			})

			// Some VMIs may already have EvacuationNodeName set
			var setEvacuation bool
			cf.GenerateStruct(&setEvacuation)
			if setEvacuation && vmi.Status.NodeName != "" {
				vmi.Status.EvacuationNodeName = vmi.Status.NodeName
			}

			vmis = append(vmis, vmi)
		}

		pods := make([]*k8sv1.Pod, 0)
		for _ = range int(numberOfPods) % maxResources {
			pod := &k8sv1.Pod{}
			cf.GenerateStruct(pod)

			if pod.Name == "" {
				pod.Name = "pod-" + rand.String(5)
			}
			if pod.Namespace == "" {
				pod.Namespace = k8sv1.NamespaceDefault
			}
			pods = append(pods, pod)
		}

		migrations := make([]*v1.VirtualMachineInstanceMigration, 0)
		for _ = range int(numberOfMigrations) % maxResources {
			migration := &v1.VirtualMachineInstanceMigration{}
			cf.GenerateStruct(migration)

			if migration.Name == "" {
				migration.Name = "migration-" + rand.String(5)
			}
			if migration.Namespace == "" {
				migration.Namespace = k8sv1.NamespaceDefault
			}
			// Link to VMI if available
			if len(vmis) > 0 && migration.Spec.VMIName == "" {
				migration.Spec.VMIName = vmis[len(migrations)%len(vmis)].Name
			}
			migrations = append(migrations, migration)
		}

		if len(vmis)+len(nodes)+len(pods)+len(migrations) == 0 {
			return
		}

		ctrl := gomock.NewController(t)
		virtClient := kubecli.NewMockKubevirtClient(ctrl)
		fakeVirtClient := kubevirtfake.NewSimpleClientset()

		vmiInformer, vmiSource := testutils.NewFakeInformerWithIndexersFor(&v1.VirtualMachineInstance{}, cache.Indexers{
			cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
			"node": func(obj interface{}) (strings []string, e error) {
				return []string{obj.(*v1.VirtualMachineInstance).Status.NodeName}, nil
			},
		})
		migrationInformer, migrationSource := testutils.NewFakeInformerFor(&v1.VirtualMachineInstanceMigration{})
		nodeInformer, nodeSource := testutils.NewFakeInformerFor(&k8sv1.Node{})
		podInformer, podSource := testutils.NewFakeInformerFor(&k8sv1.Pod{})
		defer vmiSource.Shutdown()
		defer migrationSource.Shutdown()
		defer nodeSource.Shutdown()
		defer podSource.Shutdown()
		recorder := record.NewFakeRecorder(100)
		recorder.IncludeObject = true

		kv := &v1.KubeVirt{
			ObjectMeta: metav1.ObjectMeta{
				Name:      kvObjectName,
				Namespace: kvObjectNamespace,
			},
			Spec: v1.KubeVirtSpec{
				Configuration: v1.KubeVirtConfiguration{},
			},
			Status: v1.KubeVirtStatus{
				DefaultArchitecture: stdruntime.GOARCH,
				Phase:               "Deployed",
			},
		}

		config, crdInformer, kubeVirtInformerStore, cs1, cs2 := NewFakeClusterConfigUsingKVConfig(kv)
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

		controller, _ := evacuation.NewEvacuationController(vmiInformer,
			migrationInformer,
			nodeInformer,
			podInformer,
			recorder,
			virtClient,
			config)
		mockQueue := testutils.NewMockWorkQueue(controller.Queue)
		controller.Queue = mockQueue
		defer controller.Queue.ShutDown()

		// Set up mock client
		virtClient.EXPECT().VirtualMachineInstanceMigration(k8sv1.NamespaceDefault).Return(fakeVirtClient.KubevirtV1().VirtualMachineInstanceMigrations(k8sv1.NamespaceDefault)).AnyTimes()
		kubeClient := fake.NewSimpleClientset()
		virtClient.EXPECT().CoreV1().Return(kubeClient.CoreV1()).AnyTimes()
		virtClient.EXPECT().PolicyV1().Return(kubeClient.PolicyV1()).AnyTimes()

		// Make sure that all unexpected calls to kubeClient will fail
		kubeClient.Fake.PrependReactor("*", "*", func(action k8sTesting.Action) (handled bool, obj runtime.Object, err error) {
			return true, nil, nil
		})

		// Add resources to stores and queue
		// The evacuation controller processes NODE keys - execute() looks up nodes in nodeStore
		for _, vmi := range vmis {
			vmiInformer.GetStore().Add(vmi)
		}
		// Only add NODE keys to the queue (the controller processes nodes, not VMIs)
		for _, node := range nodes {
			nodeInformer.GetStore().Add(node)
			controller.Queue.Add(node.Name) // Nodes are cluster-scoped, key is just the name
		}
		// Add pods linked to VMIs for VMIActivePodsCount check
		for i, pod := range pods {
			if i < len(vmis) {
				vmi := vmis[i]
				pod.Namespace = vmi.Namespace
				pod.OwnerReferences = []metav1.OwnerReference{
					*metav1.NewControllerRef(vmi, v1.VirtualMachineInstanceGroupVersionKind),
				}
				if pod.Labels == nil {
					pod.Labels = make(map[string]string)
				}
				pod.Labels[v1.CreatedByLabel] = string(vmi.UID)
				pod.Labels[v1.AppLabel] = "virt-launcher"
				pod.Status.Phase = k8sv1.PodRunning
			}
			podInformer.GetStore().Add(pod)
		}
		for _, migration := range migrations {
			migrationInformer.GetStore().Add(migration)
		}
		if len(nodes) == 0 {
			return
		}

		// Run the controller
		controller.Execute()
	})
}
