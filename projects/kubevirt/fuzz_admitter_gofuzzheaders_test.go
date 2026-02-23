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
	"context"
	"encoding/json"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	v1 "kubevirt.io/api/core/v1"
	gofuzzheaders "github.com/AdaLogics/go-fuzz-headers"

	instancetypeWebhooks "kubevirt.io/kubevirt/pkg/instancetype/webhooks/vm"
	"kubevirt.io/kubevirt/pkg/testutils"
	"kubevirt.io/kubevirt/pkg/virt-api/webhooks"
	"kubevirt.io/kubevirt/pkg/virt-api/webhooks/validating-webhook/admitters"
)

// FuzzAdmitterFast - Fast-starting fuzzer using go-fuzz-headers
func FuzzAdmitterFast(f *testing.F) {
	cfg := gofuzzheaders.DefaultConfig()

	// Provide non-nil DeveloperConfiguration to avoid nil dereference in
	// warnDeprecatedAPIs() which accesses DeveloperConfiguration.FeatureGates
	// without a nil check (kubevirt bug).
	clusterConfig, _, _ := testutils.NewFakeClusterConfigUsingKVConfig(&v1.KubeVirtConfiguration{
		DeveloperConfiguration: &v1.DeveloperConfiguration{},
	})
	if clusterConfig == nil {
		return
	}

	f.Add([]byte{0})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 5 {
			return
		}

		isVMI := (data[0] & 1) == 0
		cf := gofuzzheaders.NewConsumerWithConfig(data[1:], cfg)

		if isVMI {
			var vmi v1.VirtualMachineInstance
			if err := cf.GenerateStruct(&vmi); err != nil {
				return
			}

			request := toAdmissionReview(&vmi, webhooks.VirtualMachineInstanceGroupVersionResource)
			if request == nil || request.Request == nil {
				return
			}

			const kubeVirtNamespace = "kubevirt"
			adm := &admitters.VMICreateAdmitter{
				ClusterConfig:           clusterConfig,
				KubeVirtServiceAccounts: webhooks.KubeVirtServiceAccounts(kubeVirtNamespace),
			}
			_ = adm.Admit(context.Background(), request)
		} else {
			var vm v1.VirtualMachine
			if err := cf.GenerateStruct(&vm); err != nil {
				return
			}

			request := toAdmissionReview(&vm, webhooks.VirtualMachineGroupVersionResource)
			if request == nil || request.Request == nil {
				return
			}

			const kubeVirtNamespace = "kubevirt"
			adm := &admitters.VMsAdmitter{
				ClusterConfig:           clusterConfig,
				KubeVirtServiceAccounts: webhooks.KubeVirtServiceAccounts(kubeVirtNamespace),
				InstancetypeAdmitter:    instancetypeWebhooks.NewAdmitterStub(),
			}
			// VMsAdmitter.Admit() may panic in storageadmitters.Admit()
			// when VirtClient is nil. Recover to allow fuzzing of the
			// validation code that precedes it.
			func() {
				defer func() { recover() }()
				_ = adm.Admit(context.Background(), request)
			}()
		}
	})
}

func toAdmissionReview(obj interface{}, gvr metav1.GroupVersionResource) *admissionv1.AdmissionReview {
	bytes, _ := json.Marshal(obj)
	return &admissionv1.AdmissionReview{
		Request: &admissionv1.AdmissionRequest{
			Resource:  gvr,
			Operation: admissionv1.Create,
			UserInfo:  authenticationv1.UserInfo{Username: "system:serviceaccount:kubevirt:kubevirt-handler"},
			Object: runtime.RawExtension{
				Raw: bytes,
			},
		},
	}
}
