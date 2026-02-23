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

package validating_webhook

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	gofuzzheaders "github.com/AdaLogics/go-fuzz-headers"
	"go.uber.org/mock/gomock"
	admissionv1 "k8s.io/api/admission/v1"
	k8sv1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"kubevirt.io/client-go/kubecli"
	"kubevirt.io/client-go/kubevirt/fake"
	cdiv1 "kubevirt.io/containerized-data-importer-api/pkg/apis/core/v1beta1"

	v1 "kubevirt.io/api/core/v1"
	"kubevirt.io/kubevirt/pkg/testutils"
	"kubevirt.io/kubevirt/pkg/virt-api/webhooks"
)

func FuzzWebhookAdmitters(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte, admitterType uint8) {
		if len(data) < 50 {
			return
		}

		// Use go-fuzz-headers for efficient generation
		cf := gofuzzheaders.NewConsumer(data)

		// Create a realistic AdmissionReview
		ar := &admissionv1.AdmissionReview{
			TypeMeta: metav1.TypeMeta{
				Kind:       "AdmissionReview",
				APIVersion: "admission.k8s.io/v1",
			},
			Request: &admissionv1.AdmissionRequest{},
		}

		// Fuzz the request
		if err := cf.GenerateStruct(ar.Request); err != nil {
			return
		}

		// Ensure request has required fields
		if ar.Request.UID == "" {
			ar.Request.UID = "test-uid"
		}
		if ar.Request.Name == "" {
			ar.Request.Name = "test-name"
		}
		if ar.Request.Namespace == "" {
			ar.Request.Namespace = "default"
		}
		if ar.Request.Object.Raw == nil {
			ar.Request.Object.Raw = []byte("{}")
		}

		marshaledBytes, err := json.Marshal(ar)
		if err != nil {
			return
		}
		req, err := http.NewRequest("POST", "http://example.com/validate", bytes.NewReader(marshaledBytes))
		if err != nil {
			return
		}
		req.Header.Add("Content-Type", "application/json")
		resp := httptest.NewRecorder()
		ctrl := gomock.NewController(t)
		virtClient := kubecli.NewMockKubevirtClient(ctrl)
		virtClient.EXPECT().GeneratedKubeVirtClient().Return(fake.NewSimpleClientset()).AnyTimes()
		virtClient.EXPECT().CoreV1().Return(k8sfake.NewSimpleClientset().CoreV1()).AnyTimes()

		// Create proper cluster config with non-nil DeveloperConfiguration
		clusterConfig, _, _ := testutils.NewFakeClusterConfigUsingKVConfig(&v1.KubeVirtConfiguration{
			DeveloperConfiguration: &v1.DeveloperConfiguration{},
		})
		kubeVirtServiceAccounts := webhooks.KubeVirtServiceAccounts("kubevirt")

		// Create fake informers for handlers that need them
		informers := &webhooks.Informers{}
		informers.VMIPresetInformer, _ = testutils.NewFakeInformerFor(&v1.VirtualMachineInstancePreset{})
		informers.VMRestoreInformer, _ = testutils.NewFakeInformerFor(&v1.VirtualMachineInstancePreset{})
		informers.VMBackupInformer, _ = testutils.NewFakeInformerFor(&v1.VirtualMachineInstancePreset{})
		informers.DataSourceInformer, _ = testutils.NewFakeInformerFor(&cdiv1.DataSource{})
		informers.NamespaceInformer, _ = testutils.NewFakeInformerFor(&k8sv1.Namespace{})

		func() {
			defer func() { recover() }()
			switch int(admitterType) % 21 {
			case 0:
				ServeVMIUpdate(resp, req, clusterConfig, kubeVirtServiceAccounts)
			case 1:
				ServeVMIRS(resp, req, clusterConfig)
			case 2:
				ServeVMPool(resp, req, clusterConfig, kubeVirtServiceAccounts)
			case 3:
				ServeVMIPreset(resp, req)
			case 4:
				ServeMigrationCreate(resp, req, clusterConfig, virtClient, kubeVirtServiceAccounts)
			case 5:
				ServeMigrationUpdate(resp, req)
			case 6:
				ServeVMSnapshots(resp, req, clusterConfig, virtClient)
			case 7:
				ServeVMExports(resp, req, clusterConfig)
			case 8:
				ServeVmInstancetypes(resp, req)
			case 9:
				ServeVmClusterInstancetypes(resp, req)
			case 10:
				ServeVmPreferences(resp, req)
			case 11:
				ServeVmClusterPreferences(resp, req)
			case 12:
				ServeMigrationPolicies(resp, req)
			case 13:
				ServeVirtualMachineClones(resp, req, clusterConfig, virtClient)
			case 14:
				ServeVMICreate(resp, req, clusterConfig, kubeVirtServiceAccounts)
			case 15:
				ServeVMs(resp, req, clusterConfig, virtClient, informers, kubeVirtServiceAccounts)
			case 16:
				ServeVMRestores(resp, req, clusterConfig, virtClient, informers)
			case 17:
				ServeVMBackups(resp, req, clusterConfig, virtClient, informers)
			case 18:
				ServeVMBackupTrackers(resp, req, clusterConfig)
			case 19:
				ServePodEvictionInterceptor(resp, req, clusterConfig, virtClient)
			case 20:
				ServeStatusValidation(resp, req, clusterConfig, virtClient, informers, kubeVirtServiceAccounts)
			}
		}()
	})
}
