// SPDX-License-Identifier: CC0-1.0

package main

import (
	"bytes"
	"crypto/sha1"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// emulatorCAKey is the file that holds the emulator's CA in every pod.
const emulatorCAKey = "ca.pem"

// trustBundle is the emulator's CA, which every pod adds to what its image trusts, and
// the name OpenSSL looks it up by in a certificate directory.
type trustBundle struct {
	EmulatorCA []byte
	HashName   string
}

func loadTrustBundle(emulatorCAPath string) (trustBundle, error) {
	emulatorCA, err := readCertificates(emulatorCAPath, "the emulator's CA (AWS_CA_BUNDLE)")
	if err != nil {
		return trustBundle{}, err
	}
	hashName, err := openSSLHashName(emulatorCA)
	if err != nil {
		return trustBundle{}, fmt.Errorf("the emulator's CA %s: %w", emulatorCAPath, err)
	}
	return trustBundle{EmulatorCA: emulatorCA, HashName: hashName}, nil
}

func readCertificates(path, what string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%s is not set", what)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", what, err)
	}
	if _, err := firstCertificate(content); err != nil {
		return nil, fmt.Errorf("%s %s: %w", what, path, err)
	}
	return content, nil
}

func firstCertificate(content []byte) (*pem.Block, error) {
	for rest := content; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("holds no PEM certificate")
		}
		if block.Type == "CERTIFICATE" {
			return block, nil
		}
	}
}

// openSSLHashName is the file name OpenSSL looks the first certificate of content up by
// in an SSL_CERT_DIR directory: the subject hash `openssl x509 -subject_hash` prints,
// then ".0". OpenSSL hashes a canonical form of the subject (x509_name_canon in
// crypto/x509/x_name.c): every string value as a lowercased UTF8String with its
// whitespace trimmed and folded, and the RDN sets one after another without the outer
// SEQUENCE.
func openSSLHashName(content []byte) (string, error) {
	block, err := firstCertificate(content)
	if err != nil {
		return "", err
	}
	subject, err := certificateSubject(block.Bytes)
	if err != nil {
		return "", err
	}
	canonical, err := canonicalName(subject)
	if err != nil {
		return "", err
	}
	digest := sha1.Sum(canonical)
	hash := uint32(digest[0]) | uint32(digest[1])<<8 | uint32(digest[2])<<16 | uint32(digest[3])<<24
	return fmt.Sprintf("%08x.0", hash), nil
}

// certificateSubject is the DER subject of a DER certificate.
func certificateSubject(der []byte) ([]byte, error) {
	var certificate struct {
		TBS asn1.RawValue
	}
	if _, err := asn1.Unmarshal(der, &certificate); err != nil {
		return nil, fmt.Errorf("parsing the certificate: %w", err)
	}
	var tbs struct {
		Version   asn1.RawValue `asn1:"optional,explicit,tag:0"`
		Serial    asn1.RawValue
		Signature asn1.RawValue
		Issuer    asn1.RawValue
		Validity  asn1.RawValue
		Subject   asn1.RawValue
	}
	if _, err := asn1.Unmarshal(certificate.TBS.FullBytes, &tbs); err != nil {
		return nil, fmt.Errorf("parsing the certificate's TBS: %w", err)
	}
	return tbs.Subject.FullBytes, nil
}

type nameAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

func canonicalName(subject []byte) ([]byte, error) {
	var sets []asn1.RawValue
	if _, err := asn1.Unmarshal(subject, &sets); err != nil {
		return nil, fmt.Errorf("parsing the subject: %w", err)
	}
	var canonical []byte
	for _, set := range sets {
		var attributes []nameAttribute
		if _, err := asn1.UnmarshalWithParams(set.FullBytes, &attributes, "set"); err != nil {
			return nil, fmt.Errorf("parsing an RDN of the subject: %w", err)
		}
		encoded := make([][]byte, 0, len(attributes))
		for _, attribute := range attributes {
			if text, ok := stringValue(attribute.Value); ok {
				attribute.Value = asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte(canonicalText(text))}
			}
			der, err := asn1.Marshal(attribute)
			if err != nil {
				return nil, err
			}
			encoded = append(encoded, der)
		}
		// DER orders the members of a SET OF by their encoding.
		sort.Slice(encoded, func(i, j int) bool { return bytes.Compare(encoded[i], encoded[j]) < 0 })
		der, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: bytes.Join(encoded, nil)})
		if err != nil {
			return nil, err
		}
		canonical = append(canonical, der...)
	}
	return canonical, nil
}

// stringValue is the text of the string types OpenSSL canonicalizes (ASN1_MASK_CANON).
func stringValue(value asn1.RawValue) (string, bool) {
	if value.Class != asn1.ClassUniversal {
		return "", false
	}
	switch value.Tag {
	case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagIA5String, 26 /* VisibleString */ :
		return string(value.Bytes), true
	case asn1.TagT61String:
		runes := make([]rune, len(value.Bytes))
		for index, b := range value.Bytes {
			runes[index] = rune(b)
		}
		return string(runes), true
	case asn1.TagBMPString:
		units := make([]uint16, len(value.Bytes)/2)
		for index := range units {
			units[index] = uint16(value.Bytes[2*index])<<8 | uint16(value.Bytes[2*index+1])
		}
		return string(utf16.Decode(units)), true
	case 28 /* UniversalString */ :
		var text strings.Builder
		for index := 0; index+4 <= len(value.Bytes); index += 4 {
			text.WriteRune(rune(uint32(value.Bytes[index])<<24 | uint32(value.Bytes[index+1])<<16 | uint32(value.Bytes[index+2])<<8 | uint32(value.Bytes[index+3])))
		}
		return text.String(), true
	}
	return "", false
}

// canonicalText trims ASCII whitespace at both ends, folds each run of it inside into
// one space, and lowercases ASCII letters, as asn1_string_canon does.
func canonicalText(text string) string {
	isSpace := func(b byte) bool { return b == ' ' || (b >= '\t' && b <= '\r') }
	raw := []byte(text)
	start, end := 0, len(raw)
	for start < end && isSpace(raw[start]) {
		start++
	}
	for end > start && isSpace(raw[end-1]) {
		end--
	}
	var out []byte
	for index := start; index < end; index++ {
		b := raw[index]
		if isSpace(b) {
			for index+1 < end && isSpace(raw[index+1]) {
				index++
			}
			out = append(out, ' ')
			continue
		}
		if b < utf8.RuneSelf && b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		out = append(out, b)
	}
	return string(out)
}
