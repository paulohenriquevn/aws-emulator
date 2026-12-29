// SPDX-License-Identifier: CC0-1.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestThePodIdentityWebhookImageIsPinnedByVersionAndDigest(t *testing.T) {
	if !regexp.MustCompile(`^public\.ecr\.aws/eks/amazon-eks-pod-identity-webhook:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$`).MatchString(defaultPodIdentityWebhookImage) {
		t.Fatalf("got %q", defaultPodIdentityWebhookImage)
	}
}

func TestThePodIdentityWebhookRunsOnTheControlPlane(t *testing.T) {
	spec := podIdentityWebhookDeployment("us-east-1", defaultPodIdentityWebhookImage).Spec.Template.Spec

	if _, ok := spec.NodeSelector["node-role.kubernetes.io/control-plane"]; !ok {
		t.Errorf("the webhook is not held to the control plane: %v", spec.NodeSelector)
	}
	tolerated := false
	for _, toleration := range spec.Tolerations {
		if toleration.Key == "node-role.kubernetes.io/control-plane" && toleration.Effect == corev1.TaintEffectNoSchedule {
			tolerated = true
		}
	}
	if !tolerated {
		t.Errorf("the webhook does not tolerate the control plane's taint: %+v", spec.Tolerations)
	}
}

func TestThePodIdentityWebhookInjectsTheSTSAudienceAndTheRegion(t *testing.T) {
	command := strings.Join(podIdentityWebhookDeployment("us-east-1", defaultPodIdentityWebhookImage).Spec.Template.Spec.Containers[0].Command, " ")

	for _, flag := range []string{"--in-cluster=false", "--token-audience=sts.amazonaws.com", "--aws-default-region=us-east-1", "--sts-regional-endpoint=true", "--annotation-prefix=eks.amazonaws.com"} {
		if !strings.Contains(command, flag) {
			t.Errorf("the webhook runs without %s: %s", flag, command)
		}
	}
}

func TestThePodIdentityWebhookIsCalledAsOnEKS(t *testing.T) {
	webhook := podIdentityWebhookConfiguration([]byte("ca")).Webhooks[0]

	if webhook.FailurePolicy == nil || *webhook.FailurePolicy != admissionregistrationv1.Ignore {
		t.Errorf("failurePolicy is %v, want Ignore", webhook.FailurePolicy)
	}
	if webhook.ClientConfig.Service == nil || webhook.ClientConfig.Service.Name != "pod-identity-webhook" || webhook.ClientConfig.Service.Namespace != "kube-system" {
		t.Errorf("clientConfig is %+v", webhook.ClientConfig)
	}
	if !bytes.Equal(webhook.ClientConfig.CABundle, []byte("ca")) {
		t.Errorf("the webhook is not trusted by its CA")
	}
}

func TestTheEndpointWebhookIsTheProvisionersAndRefusesPodsWhenItIsDown(t *testing.T) {
	webhook := endpointWebhookConfiguration("https://10.40.0.1:9598/mutate/us-east-1/core", []byte("ca")).Webhooks[0]

	if webhook.ClientConfig.URL == nil || *webhook.ClientConfig.URL != "https://10.40.0.1:9598/mutate/us-east-1/core" {
		t.Errorf("clientConfig is %+v", webhook.ClientConfig)
	}
	if webhook.FailurePolicy == nil || *webhook.FailurePolicy != admissionregistrationv1.Fail {
		t.Errorf("failurePolicy is %v, want Fail", webhook.FailurePolicy)
	}
	// The webhook only patches the pod: it creates nothing, so it has no side effect.
	if webhook.SideEffects == nil || *webhook.SideEffects != admissionregistrationv1.SideEffectClassNone {
		t.Errorf("sideEffects is %v, want None", webhook.SideEffects)
	}
}

func TestTheEndpointWebhookIsNotCalledForKubeSystem(t *testing.T) {
	selector := endpointWebhookConfiguration("https://10.40.0.1:9598/mutate/us-east-1/core", []byte("ca")).Webhooks[0].NamespaceSelector

	excluded := false
	for _, expression := range selector.MatchExpressions {
		if expression.Key == "kubernetes.io/metadata.name" && expression.Operator == metav1.LabelSelectorOpNotIn && contains(expression.Values, "kube-system") {
			excluded = true
		}
	}
	if !excluded {
		t.Fatalf("kube-system is not excluded: %+v", selector)
	}
}

func TestKubeSystemIsSentToTheEndpointWebhookOnlyWhereItsAbsenceIsHarmless(t *testing.T) {
	webhooks := endpointWebhookConfiguration("https://10.40.0.1:9598/mutate/us-east-1/core", []byte("ca")).Webhooks
	if len(webhooks) != 2 {
		t.Fatalf("got %d webhooks, want the general one and the kube-system one", len(webhooks))
	}
	system := webhooks[1]

	selects := false
	for _, expression := range system.NamespaceSelector.MatchExpressions {
		if expression.Key == "kubernetes.io/metadata.name" && expression.Operator == metav1.LabelSelectorOpIn && contains(expression.Values, "kube-system") {
			selects = true
		}
	}
	if !selects {
		t.Errorf("the second webhook does not select kube-system: %+v", system.NamespaceSelector)
	}
	// CoreDNS and the pod identity webhook start while the provisioner is down.
	if system.FailurePolicy == nil || *system.FailurePolicy != admissionregistrationv1.Ignore {
		t.Errorf("failurePolicy is %v, want Ignore", system.FailurePolicy)
	}
	// It decides on the IRSA variables the pod identity webhook adds, so it runs again after it.
	if system.ReinvocationPolicy == nil || *system.ReinvocationPolicy != admissionregistrationv1.IfNeededReinvocationPolicy {
		t.Errorf("reinvocationPolicy is %v, want IfNeeded", system.ReinvocationPolicy)
	}
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTheTrustBundleIsTheEmulatorsCAAlone(t *testing.T) {
	pem, err := os.ReadFile("testdata/subject-hash-plain.pem")
	if err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, filepath.Join(t.TempDir(), "ca.pem"), string(pem))

	bundle, err := loadTrustBundle(path)

	if err != nil {
		t.Fatal(err)
	}
	if string(bundle.EmulatorCA) != string(pem) {
		t.Fatalf("the bundle holds %q", bundle.EmulatorCA)
	}
}

func TestAnEmulatorCAWithoutACertificateIsRefused(t *testing.T) {
	path := writeFile(t, filepath.Join(t.TempDir(), "ca.pem"), "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n")

	if _, err := loadTrustBundle(path); err == nil {
		t.Fatal("a CA file with no certificate was accepted")
	}
}

// The expected names are what `openssl x509 -noout -subject_hash` prints for each
// certificate in testdata: OpenSSL finds a CA in SSL_CERT_DIR only under that name.
func TestTheCAIsNamedTheWayOpenSSLLooksItUpInACertificateDirectory(t *testing.T) {
	for file, want := range map[string]string{
		"subject-hash-plain.pem":       "3b291c1d.0",
		"subject-hash-folded.pem":      "bb63189e.0",
		"subject-hash-multivalued.pem": "184747e0.0",
	} {
		content, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		got, err := openSSLHashName(content)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if got != want {
			t.Errorf("%s: got %s, want %s", file, got, want)
		}
	}
}

func TestOnlyAClusterThisProvisionerBuiltIsTornDownByIt(t *testing.T) {
	p := &provisioner{stateDir: t.TempDir()}
	if err := os.MkdirAll(p.clusterDir("us-east-1", "e2e"), 0o700); err != nil {
		t.Fatal(err)
	}

	if !p.provisioned("us-east-1", "e2e") {
		t.Error("a cluster with a state directory was not taken as this provisioner's")
	}
	if p.provisioned("us-east-1", "loopzero-staging-core") {
		t.Error("a kind cluster another provisioner built was taken as this one's")
	}
}

func TestAnUnavailableWebhookSaysWhatItsPodsWaitFor(t *testing.T) {
	clientset := fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pod-identity-webhook-7d9", Namespace: "kube-system", Labels: map[string]string{"app": "pod-identity-webhook"}},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{Name: "pod-identity-webhook", State: corev1.ContainerState{
				Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "toomanyrequests: Rate exceeded"},
			}}},
		},
	})

	state := podsState(context.Background(), clientset, "kube-system", "app=pod-identity-webhook")

	for _, want := range []string{"pod-identity-webhook-7d9", "Pending", "ImagePullBackOff", "Rate exceeded"} {
		if !strings.Contains(state, want) {
			t.Errorf("%q does not say %q", state, want)
		}
	}
}

func TestAnUnscheduledWebhookPodSaysWhy(t *testing.T) {
	clientset := fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pod-identity-webhook-7d9", Namespace: "kube-system", Labels: map[string]string{"app": "pod-identity-webhook"}},
		Status: corev1.PodStatus{Phase: corev1.PodPending, Conditions: []corev1.PodCondition{{
			Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: "Unschedulable", Message: "0/1 nodes are available: 1 node(s) had untolerated taint",
		}}},
	})

	state := podsState(context.Background(), clientset, "kube-system", "app=pod-identity-webhook")

	if !strings.Contains(state, "Unschedulable") || !strings.Contains(state, "untolerated taint") {
		t.Errorf("got %q", state)
	}
}

func TestAWebhookWithNoPodSaysSo(t *testing.T) {
	state := podsState(context.Background(), fake.NewSimpleClientset(), "kube-system", "app=pod-identity-webhook")

	if !strings.Contains(state, "no pod") {
		t.Errorf("got %q", state)
	}
}

func TestThePodIdentityWebhookRunsTheImageItIsGiven(t *testing.T) {
	image := "ghcr.io/example/amazon-eks-pod-identity-webhook:v0.6.19@sha256:" + strings.Repeat("a", 64)

	containers := podIdentityWebhookDeployment("us-east-1", image).Spec.Template.Spec.Containers

	if len(containers) != 1 || containers[0].Image != image {
		t.Errorf("got %+v", containers)
	}
}

func TestAWebhookImageNotPinnedByDigestIsRefused(t *testing.T) {
	for _, image := range []string{"", "public.ecr.aws/eks/amazon-eks-pod-identity-webhook:v0.6.19", "ghcr.io/example/webhook@sha256:short"} {
		if err := checkWebhookImage(image); err == nil {
			t.Errorf("%q was accepted", image)
		}
	}
	if err := checkWebhookImage(defaultPodIdentityWebhookImage); err != nil {
		t.Errorf("the default image was refused: %v", err)
	}
}
