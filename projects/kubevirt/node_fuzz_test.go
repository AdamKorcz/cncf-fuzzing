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
	"encoding/json"
	"testing"
	"time"

	"go.uber.org/mock/gomock"
	k8sv1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/client-go/kubernetes/fake"
	k8sTesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/record"
	v1 "kubevirt.io/api/core/v1"
	virtv1 "kubevirt.io/api/core/v1"
	"kubevirt.io/client-go/kubecli"
	kubevirtfake "kubevirt.io/client-go/kubevirt/fake"
	"kubevirt.io/client-go/log"

	gofuzzheaders "github.com/AdaLogics/go-fuzz-headers"

	"kubevirt.io/kubevirt/pkg/testutils"
	nodecontroller "kubevirt.io/kubevirt/pkg/virt-controller/watch/node"
	fuzztestutils "kubevirt.io/kubevirt/pkg/virt-controller/watch/testutils"
)

var (
	maxResources = 10
)

// FuzzNodeExecute add up to 10 nodes and vmis
// to the context and then runs the controller.
func FuzzNodeExecute(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte, numberOfVMs, numberOfVMI uint8) {
		// Create go-fuzz-headers consumer with custom functions
		cf := gofuzzheaders.NewConsumer(data)
		cf.AddFuncs([]interface{}{
			fuzztestutils.CustomObjectMetaFuzzer(k8sv1.NamespaceDefault),
			fuzztestutils.CustomNodeFuzzer(),
			fuzztestutils.CustomVMIFuzzer(k8sv1.NamespaceDefault),
		})

		// Create nodes with heartbeat annotations and schedulable labels
		nodes := make([]*k8sv1.Node, 0)
		for _ = range int(numberOfVMs) % maxResources {
			node := &k8sv1.Node{}
			if err := cf.GenerateStruct(node); err != nil {
				continue
			}
			if node.Name == "" {
				node.Name = "node-" + rand.String(5)
			}

			// Set heartbeat annotation - the controller checks this to determine responsiveness
			if node.Annotations == nil {
				node.Annotations = make(map[string]string)
			}
			var makeUnresponsive bool
			cf.GenerateStruct(&makeUnresponsive)
			if makeUnresponsive {
				// Old timestamp - node will be considered unresponsive (>5min ago)
				oldTime := metav1.NewTime(time.Now().Add(-10 * time.Minute))
				heartbeat, _ := json.Marshal(oldTime)
				node.Annotations[virtv1.VirtHandlerHeartbeat] = string(heartbeat)
			} else {
				// Recent timestamp - node is responsive
				now := metav1.Now()
				heartbeat, _ := json.Marshal(now)
				node.Annotations[virtv1.VirtHandlerHeartbeat] = string(heartbeat)
			}

			// Set schedulable label
			if node.Labels == nil {
				node.Labels = make(map[string]string)
			}
			node.Labels[virtv1.NodeSchedulable] = "true"

			nodes = append(nodes, node)
		}

		vmis := make([]*virtv1.VirtualMachineInstance, 0)
		for _ = range int(numberOfVMI) % maxResources {
			vmi := &virtv1.VirtualMachineInstance{}
			if err := cf.GenerateStruct(vmi); err != nil {
				continue
			}
			if vmi.Name == "" {
				vmi.Name = "vmi-" + rand.String(5)
			}
			if vmi.Namespace == "" {
				vmi.Namespace = k8sv1.NamespaceDefault
			}

			// Assign VMI to one of the nodes so the controller can correlate them
			if len(nodes) > 0 {
				nodeIdx := len(vmis) % len(nodes)
				vmi.Status.NodeName = nodes[nodeIdx].Name
			}

			// Set a running phase so the controller considers it active
			vmi.Status.Phase = virtv1.Running

			vmis = append(vmis, vmi)
		}
		// There is no point in continuing
		// if we have not created any resources.
		if len(nodes) == 0 || len(vmis) == 0 {
			return
		}
		// ignore logs
		var b bytes.Buffer
		log.Log.SetIOWriter(bufio.NewWriter(&b))

		// Done creating resources. These are not yet in
		// the queue or any caches.

		// Create the controller
		ctrl := gomock.NewController(t)
		virtClient := kubecli.NewMockKubevirtClient(ctrl)
		fakeVirtClient := kubevirtfake.NewSimpleClientset()

		nodeInformer, nodeCs := testutils.NewFakeInformerFor(&k8sv1.Node{})
		vmiInformer, vmiCs := testutils.NewFakeInformerFor(&v1.VirtualMachineInstance{})

		// We need to shut down the controller sources to avoid excessive memory usage
		defer nodeCs.Shutdown()
		defer vmiCs.Shutdown()
		recorder := record.NewFakeRecorder(100)
		recorder.IncludeObject = true

		controller, _ := nodecontroller.NewController(virtClient, nodeInformer, vmiInformer, recorder)

		// Wrap our workqueue to have a way to detect when we are done processing updates
		mockQueue := testutils.NewMockWorkQueue(controller.Queue)
		controller.Queue = mockQueue
		defer controller.Queue.ShutDown()

		nodecontroller.SetRecheckInternal(controller, 10*time.Millisecond)

		// Set up mock client
		virtClient.EXPECT().VirtualMachineInstance(metav1.NamespaceAll).Return(fakeVirtClient.KubevirtV1().VirtualMachineInstances(metav1.NamespaceAll)).AnyTimes()
		virtClient.EXPECT().VirtualMachineInstance(metav1.NamespaceDefault).Return(fakeVirtClient.KubevirtV1().VirtualMachineInstances(metav1.NamespaceDefault)).AnyTimes()
		kubeClient := fake.NewSimpleClientset()
		virtClient.EXPECT().CoreV1().Return(kubeClient.CoreV1()).AnyTimes()
		virtClient.EXPECT().AppsV1().Return(kubeClient.AppsV1()).AnyTimes()

		// Make sure that all unexpected calls to kubeClient will fail
		kubeClient.Fake.PrependReactor("*", "*", func(action k8sTesting.Action) (handled bool, obj runtime.Object, err error) {
			return true, nil, nil
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		// Add resources to both stores and queue
		for _, node := range nodes {
			nodeInformer.GetStore().Add(node)
			// Node controller queues node names as keys
			controller.Queue.Add(node.Name)
		}
		for _, vmi := range vmis {
			vmiInformer.GetStore().Add(vmi)
			// Also create VMIs in the fake client for patch/update operations
			fakeVirtClient.KubevirtV1().VirtualMachineInstances(vmi.Namespace).Create(ctx, vmi, metav1.CreateOptions{})
			// Queue the node name for this VMI so the controller checks it
			if vmi.Status.NodeName != "" {
				controller.Queue.Add(vmi.Status.NodeName)
			}
		}

		// If the queue is empty, we won't proceed
		if controller.Queue.Len() == 0 {
			return
		}

		// Run the controller
		controller.Execute()
	})
}
