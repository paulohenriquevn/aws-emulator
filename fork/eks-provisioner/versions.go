// SPDX-License-Identifier: CC0-1.0

package main

import (
	"fmt"
	"sort"
	"strings"
)

// nodeImages are the kind node images this provisioner runs, by Kubernetes minor version,
// pinned by digest as kind's release notes list them. 1.34 to 1.37 are the images kind
// v0.33.0 publishes, the kind this provisioner is built with (go.mod). kind v0.33.0
// publishes none older than 1.34, so 1.33 keeps the image kind v0.32.0 published and 1.31
// and 1.32 the ones of kind v0.31.0; this provisioner's end-to-end run (e2e.sh) covers 1.37
// only.
var nodeImages = map[string]string{
	"1.37": "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5",
	"1.36": "kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed",
	"1.35": "kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0",
	"1.34": "kindest/node:v1.34.11@sha256:44e222ee2132dab25ff87301682f89eb82c7880ea3a1bf543bfe9708fd08d67d",
	"1.33": "kindest/node:v1.33.12@sha256:3f5c8443c620245e4d355cfe09e96a91ead32ceaa569d3f1ca9edf0cb2fe2ff4",
	"1.32": "kindest/node:v1.32.11@sha256:5fc52d52a7b9574015299724bd68f183702956aa4a2116ae75a63cb574b35af8",
	"1.31": "kindest/node:v1.31.14@sha256:6f86cf509dbb42767b6e79debc3f2c32e4ee01386f0489b3b2be24b0a55aac2b",
}

// nodeImage is the kind node image for an EKS cluster's Kubernetes version ("1.34"), or an
// error naming the versions that have one.
func nodeImage(version string) (string, error) {
	if image, ok := nodeImages[strings.TrimSpace(version)]; ok {
		return image, nil
	}
	supported := make([]string, 0, len(nodeImages))
	for minor := range nodeImages {
		supported = append(supported, minor)
	}
	sort.Strings(supported)
	return "", fmt.Errorf("Kubernetes %q has no kind node image here; create the cluster with one of %s", version, strings.Join(supported, ", "))
}
