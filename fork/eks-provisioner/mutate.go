// SPDX-License-Identifier: CC0-1.0

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// caVolumeName is the volume the emulator's CA reaches a pod's containers through.
	caVolumeName = "aws-emulator-ca"
	// caMountPath is where every container finds the emulator's CA.
	caMountPath = "/etc/aws-emulator"
	// caAnnotation carries the emulator's CA on the pod itself, for the downward API to
	// write into caMountPath. Nothing namespaced is created for it, so a policy on what
	// may be created in a namespace (an operator's own admission webhook) cannot keep
	// the pod from starting, as nothing would on Amazon EKS.
	caAnnotation = "eks-provisioner.aws-emulator.internal/ca-pem"
	// annotationsLimit is the most bytes, keys and values together, that the API server
	// accepts in an object's annotations (TotalAnnotationSizeLimitB in apimachinery).
	annotationsLimit = 256 * 1024
)

// clientCertificateDirectories is SSL_CERT_DIR in every container: the emulator's CA
// first, then the directories Go and OpenSSL read when SSL_CERT_DIR is not set (Go's
// certDirectories on Linux, which cover OpenSSL's on Debian, Alpine and Red Hat). Both
// still read the image's own bundle file, which SSL_CERT_FILE would replace.
var clientCertificateDirectories = []string{caMountPath, "/etc/ssl/certs", "/etc/pki/tls/certs"}

// excludedNamespaces are left as Amazon EKS leaves them: the cluster's own components
// run there and keep starting while the provisioner, which serves this webhook, is down.
// A pod there that has an IRSA role (the AWS Load Balancer Controller, the EBS CSI
// driver) still gets the endpoint, or it would exchange its token at the real STS.
var excludedNamespaces = map[string]bool{"kube-system": true}

// irsaTokenVolume is the volume amazon-eks-pod-identity-webhook adds for the role's token.
const irsaTokenVolume = "aws-iam-token"

// hasIRSARole is whether the pod identity webhook gave pod a role.
func hasIRSARole(pod *corev1.Pod) bool {
	for _, volume := range pod.Spec.Volumes {
		if volume.Name == irsaTokenVolume {
			return true
		}
	}
	for _, container := range append(append([]corev1.Container{}, pod.Spec.InitContainers...), pod.Spec.Containers...) {
		if setsVariable(container, "AWS_ROLE_ARN") {
			return true
		}
	}
	return false
}

var podsResource = metav1.GroupVersionResource{Version: "v1", Resource: "pods"}

// endpointInjection is what makes a pod's AWS clients reach the emulator instead of
// *.amazonaws.com: its endpoint, and its CA.
type endpointInjection struct {
	// GatewayIP is the address pods reach the emulator at, and Port its port there.
	GatewayIP string
	Port      string
	Trust     trustBundle
}

// patchOperation is one RFC 6902 JSON patch operation.
type patchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// environment is what every container gets, unless it sets the variable itself.
// AWS_ENDPOINT_URL_STS is there because the AWS SDK for Go v2 builds the STS client of
// its default credential chain before it reads AWS_ENDPOINT_URL. AWS_CA_BUNDLE holds
// the emulator's CA alone, since every call an AWS SDK makes goes to the emulator.
// Clients that ignore it get the CA added to what their image trusts: Go and OpenSSL
// through SSL_CERT_DIR, Node.js through NODE_EXTRA_CA_CERTS. SSL_CERT_FILE is left
// alone, because it would replace the image's roots, which on Amazon EKS are all a pod
// trusts.
//
// The endpoint names the emulator by emulatorHostname, except for S3: an SDK addresses a
// bucket under the endpoint's host (`<bucket>.aws.emulator.internal`) unless that host is
// an address, and no /etc/hosts entry covers every bucket, so S3 keeps the gateway's address,
// where SDKs address buckets by path. A pod on the node's network reads the node's
// /etc/hosts, which hostAliases do not reach, so it gets the address throughout.
func (injection endpointInjection) environment(pod *corev1.Pod) []corev1.EnvVar {
	emulatorCA := caMountPath + "/" + emulatorCAKey
	byAddress := "https://" + net.JoinHostPort(injection.GatewayIP, injection.Port)
	byName := "https://" + net.JoinHostPort(emulatorHostname, injection.Port)
	if pod.Spec.HostNetwork {
		byName = byAddress
	}
	return []corev1.EnvVar{
		{Name: "AWS_ENDPOINT_URL", Value: byName},
		{Name: "AWS_ENDPOINT_URL_STS", Value: byName},
		{Name: "AWS_ENDPOINT_URL_S3", Value: byAddress},
		{Name: "AWS_CA_BUNDLE", Value: emulatorCA},
		{Name: "SSL_CERT_DIR", Value: strings.Join(clientCertificateDirectories, ":")},
		{Name: "NODE_EXTRA_CA_CERTS", Value: emulatorCA},
	}
}

// patch is the JSON patch that gives every container and init container of pod the
// emulator's endpoint and CA, and the pod the CA's annotation and the /etc/hosts entry
// its name needs, or nil when the pod is left alone: it runs in an excluded
// namespace with no IRSA role, already names an endpoint of its own, or was patched already.
func (injection endpointInjection) patch(namespace string, pod *corev1.Pod) []patchOperation {
	if excludedNamespaces[namespace] && !hasIRSARole(pod) {
		return nil
	}
	for _, volume := range pod.Spec.Volumes {
		if volume.Name == caVolumeName {
			return nil
		}
	}
	for _, container := range append(append([]corev1.Container{}, pod.Spec.InitContainers...), pod.Spec.Containers...) {
		for _, variable := range container.Env {
			if variable.Name == "AWS_ENDPOINT_URL" {
				return nil
			}
		}
	}
	var operations []patchOperation
	if len(pod.Annotations) == 0 {
		operations = append(operations, patchOperation{Op: "add", Path: "/metadata/annotations", Value: map[string]string{caAnnotation: string(injection.Trust.EmulatorCA)}})
	} else {
		operations = append(operations, patchOperation{Op: "add", Path: "/metadata/annotations/" + escapePointer(caAnnotation), Value: string(injection.Trust.EmulatorCA)})
	}
	fromAnnotation := &corev1.ObjectFieldSelector{FieldPath: "metadata.annotations['" + caAnnotation + "']"}
	volume := corev1.Volume{Name: caVolumeName, VolumeSource: corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{
		Items: []corev1.DownwardAPIVolumeFile{
			{Path: emulatorCAKey, FieldRef: fromAnnotation},
			{Path: injection.Trust.HashName, FieldRef: fromAnnotation},
		},
	}}}
	operations = appendTo(operations, "/spec/volumes", len(pod.Spec.Volumes) == 0, volume)
	if alias, ok := injection.hostAlias(pod); ok && !pod.Spec.HostNetwork {
		operations = appendTo(operations, "/spec/hostAliases", len(pod.Spec.HostAliases) == 0, alias)
	}
	mount := corev1.VolumeMount{Name: caVolumeName, MountPath: caMountPath, ReadOnly: true}
	fields := []struct {
		name       string
		containers []corev1.Container
	}{{"initContainers", pod.Spec.InitContainers}, {"containers", pod.Spec.Containers}}
	for _, field := range fields {
		for index, container := range field.containers {
			base := "/spec/" + field.name + "/" + strconv.Itoa(index)
			var missing []any
			for _, variable := range injection.environment(pod) {
				if !setsVariable(container, variable.Name) {
					missing = append(missing, variable)
				}
			}
			operations = appendTo(operations, base+"/env", len(container.Env) == 0, missing...)
			operations = appendTo(operations, base+"/volumeMounts", len(container.VolumeMounts) == 0, mount)
		}
	}
	return operations
}

// hostAlias is the /etc/hosts entry that maps the emulator's names to the gateway, leaving
// out a name the pod already maps itself; false when the pod maps them all.
func (injection endpointInjection) hostAlias(pod *corev1.Pod) (corev1.HostAlias, bool) {
	aliased := map[string]bool{}
	for _, alias := range pod.Spec.HostAliases {
		for _, name := range alias.Hostnames {
			aliased[name] = true
		}
	}
	alias := corev1.HostAlias{IP: injection.GatewayIP}
	for _, name := range emulatorHostnames() {
		if !aliased[name] {
			alias.Hostnames = append(alias.Hostnames, name)
		}
	}
	return alias, len(alias.Hostnames) > 0
}

// annotationBytes is what the API server counts against annotationsLimit for pod once
// the CA's annotation is added.
func (injection endpointInjection) annotationBytes(pod *corev1.Pod) int {
	total := len(caAnnotation) + len(injection.Trust.EmulatorCA)
	for key, value := range pod.Annotations {
		if key != caAnnotation {
			total += len(key) + len(value)
		}
	}
	return total
}

// escapePointer escapes a key for a JSON pointer (RFC 6901).
func escapePointer(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

// appendTo adds values to the array at path, creating it when the object has none.
func appendTo(operations []patchOperation, path string, absent bool, values ...any) []patchOperation {
	if len(values) == 0 {
		return operations
	}
	if absent {
		return append(operations, patchOperation{Op: "add", Path: path, Value: values})
	}
	for _, value := range values {
		operations = append(operations, patchOperation{Op: "add", Path: path + "/-", Value: value})
	}
	return operations
}

func setsVariable(container corev1.Container, name string) bool {
	for _, variable := range container.Env {
		if variable.Name == name {
			return true
		}
	}
	return false
}

// admit answers one AdmissionReview for a pod. A pod whose annotations the CA would push
// past the API server's limit is refused here, naming the limit, rather than by the API
// server with a message about annotations the pod's author never wrote.
func admit(review admissionv1.AdmissionReview, injection endpointInjection) *admissionv1.AdmissionResponse {
	request := review.Request
	response := &admissionv1.AdmissionResponse{UID: request.UID, Allowed: true}
	if request.Resource != podsResource || request.Operation != admissionv1.Create {
		return response
	}
	var pod corev1.Pod
	if err := json.Unmarshal(request.Object.Raw, &pod); err != nil {
		return refuse(response, "the object is not a pod: "+err.Error())
	}
	operations := injection.patch(request.Namespace, &pod)
	if operations == nil {
		return response
	}
	if size := injection.annotationBytes(&pod); size > annotationsLimit {
		return refuse(response, fmt.Sprintf("the emulator's CA travels in the pod's annotation %s, and with it the pod's annotations would hold %d bytes, over the API server's limit of %d; shrink the pod's own annotations by %d bytes", caAnnotation, size, annotationsLimit, size-annotationsLimit))
	}
	patch, err := json.Marshal(operations)
	if err != nil {
		return refuse(response, "encoding the patch: "+err.Error())
	}
	patchType := admissionv1.PatchTypeJSONPatch
	response.Patch, response.PatchType = patch, &patchType
	return response
}

func refuse(response *admissionv1.AdmissionResponse, message string) *admissionv1.AdmissionResponse {
	response.Allowed = false
	response.Result = &metav1.Status{Status: metav1.StatusFailure, Message: message, Reason: metav1.StatusReasonInternalError, Code: http.StatusInternalServerError}
	return response
}

// servePodMutations answers POST /mutate/{region}/{cluster}, the endpoint injection
// webhook the cluster's API server calls for every pod it creates.
func (p *provisioner) servePodMutations(writer http.ResponseWriter, request *http.Request) {
	region, cluster, ok := strings.Cut(strings.TrimPrefix(request.URL.Path, "/mutate/"), "/")
	if request.Method != http.MethodPost || !ok || region == "" || cluster == "" {
		http.Error(writer, "POST /mutate/{region}/{cluster}", http.StatusNotFound)
		return
	}
	var review admissionv1.AdmissionReview
	if err := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 4<<20)).Decode(&review); err != nil || review.Request == nil {
		http.Error(writer, fmt.Sprintf("the body is not an AdmissionReview with a request: %v", err), http.StatusBadRequest)
		return
	}
	injection := endpointInjection{GatewayIP: p.gatewayIP, Port: p.gatewayPort, Trust: p.trust}
	review.Response = admit(review, injection)
	if !review.Response.Allowed {
		p.log.Error("pod refused", "cluster", cluster, "region", region, "namespace", review.Request.Namespace, "reason", review.Response.Result.Message)
	}
	review.Request = nil
	writer.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(writer).Encode(review); err != nil {
		p.log.Error("answering an AdmissionReview", "error", err)
	}
}
