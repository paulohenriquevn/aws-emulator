// SPDX-License-Identifier: CC0-1.0

//! The Docker Registry v2 data plane: the endpoint a `docker pull` (and anything built on
//! containerd) actually talks to.
//!
//! # The rule this module implements
//!
//! Amazon ECR serves the Docker Registry HTTP API V2 on the registry endpoint it publishes
//! for a registry (AWS's own `<account>.dkr.ecr.<region>.amazonaws.com`, and here the
//! endpoint a caller reached this emulator on, which is what `GetAuthorizationToken`
//! reports as its `proxyEndpoint`): a request to `/v2/<name>/manifests/<reference>`
//! carrying the `docker login` credential answers the manifest that repository holds for
//! the reference, and one to `/v2/<name>/blobs/<digest>` answers the blob's own bytes. That
//! endpoint is what a pull IS — the control-plane operations (`BatchGetImage`,
//! `GetDownloadUrlForLayer`) are the API spelling of the same reads — so a registry that
//! does not serve it cannot be pulled from by any Docker-compatible client.
//!
//! The path space is claimed whatever host the request arrived on, because that endpoint is
//! whichever address the client was handed: this emulator serves one registry, and the
//! repository a request names is resolved in it.
//!
//! Those paths name no modelled operation of this service (every operation is `POST /` on
//! awsJson1_1), so the same two seams carry this plane as carry the layer download plane:
//! [`Service::can_handle`](smithy_server_runtime::Service::can_handle) claims the path
//! space, and [`Service::override_routing_error`](smithy_server_runtime::Service::override_routing_error)
//! serves it — which is also BEFORE authentication, because what authorises a registry
//! request is its own Basic credential rather than a SigV4 signature.
//!
//! # What authorises one
//!
//! The credential `GetAuthorizationToken` minted, presented as HTTP Basic authorization:
//! the token decodes to `user:password` "for private registry authentication using `docker
//! login`" (`AuthorizationData$authorizationToken`), so a client sends exactly that pair.
//! The password is checked against the issues this registry recorded
//! (`crate::state::registry_v2`), so a credential this registry never minted, one it minted
//! for a window that has closed, and no credential at all each reach no repository — a
//! private registry's contents stay private, and nothing here is served anonymously.
//!
//! # What a pull changes
//!
//! A manifest GET is the pull, and ECR records two things about one: the image's
//! `lastRecordedPullTime` and the `AWS/ECR` `RepositoryPullCount` datapoint for the
//! repository (`crate::state::pull_metrics`). A `HEAD` of the same address is a client
//! checking whether the manifest is there — containerd's existence probe — and transfers no
//! image, so it records neither. A blob fetch is part of the pull the manifest already
//! counted, so it records nothing of its own.
//!
//! # What a push writes
//!
//! A `docker push` (and BuildKit, and containerd) uploads each blob it does not find with
//! a `HEAD /v2/<name>/blobs/<digest>`, through an upload session
//! (`POST /v2/<name>/blobs/uploads/`, `PATCH` chunks into it, `PUT ?digest=` to finish) or
//! in one request (`POST …/uploads/?digest=`), and then `PUT`s the manifest by tag or by
//! digest. Every write goes through the store functions the control-plane push makes
//! (`crate::state::image_push`): a session is the same in-flight upload record
//! `InitiateLayerUpload` opens, a finished blob the same layer record
//! `CompleteLayerUpload` registers, and a manifest the same image record `PutImage`
//! stores, so what a registry push wrote is what `DescribeImages`, `ListImages` and
//! `BatchGetImage` report and what the pull routes above serve. A push to a repository
//! this registry does not hold creates it when a repository creation template applied
//! for `CREATE_ON_PUSH` matches its name, and is refused otherwise.
//!
//! A cross-repository mount is answered with an upload session, which is what ECR
//! answers while blob mounting is not enabled for a registry. The one thing a push here
//! does not do that `PutImage` does is publish its EventBridge event: that takes the
//! in-process callback an operation context carries, and this plane is served before any
//! operation is named.
//!
//! # Its envelope
//!
//! A registry client is not an AWS SDK client: a refusal is the registry API's own error
//! document, `{"errors":[{"code":…,"message":…}]}` with the code and status the Docker
//! Registry HTTP API V2 error-code table states for that condition, and every response
//! carries the API version header a client reads to discover that this endpoint speaks V2.

use super::*;

/// The path space the Docker Registry v2 API is served under — the `/v2/` prefix that API
/// defines its whole surface beneath.
pub(super) const REGISTRY_V2_PATH_PREFIX: &str = "/v2";

/// The header a registry answers every request with to state which version of the registry
/// API it speaks, and its value for this one: "application/vnd.docker.distribution.…"
/// clients read it to decide they are talking to a V2 registry at all.
const API_VERSION_HEADER: &str = "docker-distribution-api-version";

/// See [`API_VERSION_HEADER`].
const API_VERSION: &str = "registry/2.0";

/// The header a registry states the content digest of what it served in, so a client can
/// verify the bytes it received address the content it asked for.
const CONTENT_DIGEST_HEADER: &str = "docker-content-digest";

/// The media type of a registry API document that is not content: the version check's own
/// body and every error document. It is also what a manifest stored under no media type at
/// all is served as — a JSON document whose own schema nothing stated.
const REGISTRY_JSON_CONTENT_TYPE: &str = "application/json";

/// The media type a blob is served under: a layer is opaque bytes to the registry, which is
/// the type the layer download plane serves the same bytes under.
const BLOB_CONTENT_TYPE: &str = crate::state::LAYER_DOWNLOAD_CONTENT_TYPE;

/// The authentication scheme a registry request presents its credential in, lowercased for
/// the case-insensitive comparison an HTTP scheme token takes.
const BASIC_SCHEME: &str = "basic";

/// The service a 401's `WWW-Authenticate` challenge names, as ECR's registry endpoint
/// names itself to a client deciding where to fetch a credential from.
const CHALLENGE_SERVICE: &str = "ecr.amazonaws.com";

/// The most bytes of a presented `Authorization` header this plane decodes.
///
/// The header is a caller's and its value is base64-decoded, so the work one request can
/// set off is bounded before the decode. An authorization token is the base64 of
/// `AWS:<password>`, a few hundred characters, so this is well past any credential this
/// registry mints and far below anything that would cost the host.
const MAX_CREDENTIAL_HEADER_BYTES: usize = 8 * 1024;

/// The most `Accept` media types this plane reads off one request.
///
/// The list is a caller's, and each entry is compared against the schemas the stored
/// manifest can be served in, so its length is bounded rather than taken as given. A
/// registry client offers a handful (the manifest schemas and index types it understands).
const MAX_ACCEPTED_MEDIA_TYPES: usize = 32;

/// The most characters of a media type this plane states in a header. A media type is a
/// short label with a few parameters; a longer value is not one.
const MAX_MEDIA_TYPE_LENGTH: usize = 255;

/// The read methods this plane serves: a `GET` carries the content and a `HEAD` reports on
/// it without the bytes.
const REGISTRY_READ_METHODS: &str = "GET, HEAD";

/// The message a request the principal behind its token may not make is refused with: the
/// registry API's `DENIED` wording.
const DENIED_MESSAGE: &str = "requested access to the resource is denied";

/// The ECR operation a registry request stands for, which is the action it is authorized
/// as ("Amazon ECR registry permissions": a push takes `ecr:InitiateLayerUpload`,
/// `ecr:UploadLayerPart`, `ecr:CompleteLayerUpload` and `ecr:PutImage`, a pull
/// `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer`, and a blob check
/// `ecr:BatchCheckLayerAvailability`), with the repository it names. `None` for a request
/// naming no repository, and for a method the endpoint does not serve, which is refused as
/// unsupported without a decision.
fn registry_operation<'a>(target: &'a RegistryV2Target, method: &str) -> Option<(&'static str, &'a str)> {
    let operation = match (target, method) {
        (RegistryV2Target::Manifest { .. }, "GET" | "HEAD") => "BatchGetImage",
        (RegistryV2Target::Manifest { .. }, "PUT") => "PutImage",
        (RegistryV2Target::Blob { .. }, "GET") => "GetDownloadUrlForLayer",
        (RegistryV2Target::Blob { .. }, "HEAD") => "BatchCheckLayerAvailability",
        (RegistryV2Target::BlobUploads { .. }, "POST") => "InitiateLayerUpload",
        (RegistryV2Target::BlobUpload { .. }, "PUT") => "CompleteLayerUpload",
        (RegistryV2Target::BlobUpload { .. }, "GET" | "PATCH" | "DELETE") => "UploadLayerPart",
        _ => return None,
    };
    let repository_name = match target {
        RegistryV2Target::Manifest { repository_name, .. }
        | RegistryV2Target::Blob { repository_name, .. }
        | RegistryV2Target::BlobUploads { repository_name }
        | RegistryV2Target::BlobUpload { repository_name, .. } => repository_name.as_str(),
        RegistryV2Target::Version | RegistryV2Target::Unserved => return None,
    };
    Some((operation, repository_name))
}

/// What a request to the registry's `/v2` path space addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RegistryV2Target {
    /// `/v2/` itself: the version check a client makes to discover the API and the
    /// authentication it has to present.
    Version,
    /// `/v2/<name>/manifests/<reference>`: the manifest the repository holds for a tag or
    /// a digest — the document a pull starts from.
    Manifest {
        /// The repository the reference is resolved in.
        repository_name: String,
        /// The tag or digest the manifest is addressed by.
        reference: String,
    },
    /// `/v2/<name>/blobs/<digest>`: one blob of the repository, by its content digest.
    Blob {
        /// The repository the blob is held by.
        repository_name: String,
        /// The digest addressing it.
        digest: String,
    },
    /// `/v2/<name>/blobs/uploads/`: where a push opens a blob upload session, or uploads a
    /// whole blob in one request.
    BlobUploads {
        /// The repository the blob is pushed into.
        repository_name: String,
    },
    /// `/v2/<name>/blobs/uploads/<uuid>`: one open upload session, which a push appends
    /// chunks to, asks the progress of, finishes or cancels.
    BlobUpload {
        /// The repository the upload was opened against.
        repository_name: String,
        /// The id the session was opened under.
        upload_id: String,
    },
    /// An endpoint the registry API DEFINES beneath a repository name that this registry
    /// does not serve — a tag listing, a referrers query — or one it does serve, addressed
    /// by a path carrying no repository name or no reference. It is this registry's to
    /// refuse as an unsupported registry operation rather than to leave to service
    /// discovery.
    Unserved,
}

/// Whether this service claims `parts` as a registry request.
///
/// Two things have to hold, and the second is what keeps this claim off another service's
/// traffic: the path has to address an endpoint of the registry API ([`registry_v2_target`];
/// the `/v2` space is NOT this registry's alone — a REST service of another family
/// publishes `/v2/...` paths of its own), and the request has to name NO service, which is
/// exactly the `UnknownService` case this claim exists to prevent. A registry client is not
/// an AWS API client: it presents a Basic credential or none, names no `X-Amz-Target`, and
/// addresses either this registry's endpoint host (whose first label is the account id, so
/// it names no service) or the emulator's own socket. A request that DOES resolve a route
/// key is left to the service that key names.
pub(super) fn claims_registry_v2(parts: &::http::request::Parts) -> bool {
    registry_v2_target(parts.uri.path()).is_some()
        && ::smithy_server_runtime::resolve_route_key(parts).is_none()
}

/// What a request path addresses in the registry API, or `None` when the path addresses no
/// endpoint of that API.
///
/// The repository name is everything between the prefix and the endpoint's own two
/// segments, because a repository name "can be specified with namespace levels" — it
/// carries `/` separators of its own — so the endpoint is read from the END of the path.
/// Every segment is percent-decoded, the way the layer download plane reads one
/// (`crate::state::parse_layer_download_path`).
///
/// The endpoint names are the Docker Registry HTTP API V2's own: `manifests` and `blobs`,
/// which this registry serves, plus `tags`, `referrers` and the `uploads` of a push, which
/// it does not. A path naming none of them is no registry endpoint at all, whatever it is.
pub(super) fn registry_v2_target(path: &str) -> Option<RegistryV2Target> {
    let rest = path.strip_prefix(REGISTRY_V2_PATH_PREFIX)?;
    if rest.is_empty() || rest == "/" {
        return Some(RegistryV2Target::Version);
    }
    let rest = rest.strip_prefix('/')?;
    let mut segments: Vec<&str> = rest.split('/').collect();
    // The endpoint is the last two segments: `<kind>/<reference>`.
    let (Some(reference), Some(kind)) = (segments.pop(), segments.pop()) else {
        return None;
    };
    // An upload session lives one level deeper, `<name>/blobs/uploads/<uuid>`, and the
    // place a session is opened is `<name>/blobs/uploads/` (or, without the trailing slash,
    // `<name>/blobs/uploads`, which no digest can be confused with).
    if kind == "uploads" && segments.last() == Some(&"blobs") {
        segments.pop();
        let repository_name = segments.join("/");
        if repository_name.is_empty() {
            return Some(RegistryV2Target::Unserved);
        }
        let repository_name = ::smithy_server_runtime::percent_decode(&repository_name);
        return Some(if reference.is_empty() {
            RegistryV2Target::BlobUploads { repository_name }
        } else {
            RegistryV2Target::BlobUpload {
                repository_name,
                upload_id: ::smithy_server_runtime::percent_decode(reference),
            }
        });
    }
    if kind == "blobs" && reference == "uploads" && !segments.is_empty() {
        return Some(RegistryV2Target::BlobUploads {
            repository_name: ::smithy_server_runtime::percent_decode(&segments.join("/")),
        });
    }
    let repository_name = segments.join("/");
    let addressed = !repository_name.is_empty() && !reference.is_empty();
    let decoded = || ::smithy_server_runtime::percent_decode(&repository_name);
    Some(match kind {
        "manifests" if addressed => RegistryV2Target::Manifest {
            repository_name: decoded(),
            reference: ::smithy_server_runtime::percent_decode(reference),
        },
        "blobs" if addressed => RegistryV2Target::Blob {
            repository_name: decoded(),
            digest: ::smithy_server_runtime::percent_decode(reference),
        },
        // An endpoint of this API this registry does not serve, and a served one addressed
        // by a path that names no repository or no reference.
        "manifests" | "blobs" | "tags" | "referrers" | "uploads" => RegistryV2Target::Unserved,
        // No endpoint of the registry API: not this registry's path.
        _ => return None,
    })
}

impl<Eng: Send + Sync + 'static> EmulatedService<Eng> {
    /// Serve one request to this registry's Docker Registry v2 endpoint.
    ///
    /// The credential is checked first — a client that presents none is challenged before
    /// anything about the repository or the operation is read, so a refused request learns
    /// nothing about what this registry holds, and a push is challenged exactly as a pull
    /// is — then the method the path addresses, and only then the content.
    pub(super) fn serve_registry_v2(
        &self,
        req: &RtRequest,
        target: &RegistryV2Target,
    ) -> RtResponse {
        let Some(state) = crate::state::service_state(&*self.engine) else {
            return registry_error(500, "UNKNOWN", "the ecr repository store is unavailable");
        };
        let now = ::std::time::SystemTime::now();

        // The credential this registry minted, or the challenge a client answers by
        // fetching one. The expiries the clock has already made due are written down
        // first: they fall due whether or not anybody presents a credential, so
        // materialising them changes nothing a later caller sees.
        let Some(password) = presented_password(req) else {
            return unauthorized(req);
        };
        let credential = {
            let mut store = state.lock();
            store.reclaim_expired_registry_credentials(now);
            match store.honoured_registry_credential(&password, now) {
                Some(honoured) => honoured.clone(),
                None => return unauthorized(req),
            }
        };
        let principal_arn = credential.principal_arn.clone();

        // The registry API names an operation by method and path together, so a method an
        // endpoint does not serve is a registry operation this registry does not support.
        let method = req.method();

        // Then whether the principal the token was issued to may take the action the request
        // stands for on the repository it names, decided as a signed call of that action is
        // (see `crate::state::authorization`). No lock is held across the decision, which
        // reads this store again for the repository's tags and policy.
        if let Some((operation, repository_name)) = registry_operation(target, method) {
            if let Some(reason) = crate::state::authorization::registry_refusal(
                &*self.engine,
                &credential,
                operation,
                repository_name,
            ) {
                ::tracing::info!(
                    target: "emulator::audit",
                    audit = true,
                    operation,
                    outcome = "refused_access_denied",
                    principal = %principal_arn,
                    repository = %repository_name,
                    %reason,
                    "a registry request was refused"
                );
                return registry_error(403, "DENIED", DENIED_MESSAGE);
            }
        }
        match target {
            RegistryV2Target::Version if is_read(method) => version_check(),
            RegistryV2Target::Version => registry_unsupported(REGISTRY_READ_METHODS),
            RegistryV2Target::Manifest {
                repository_name,
                reference,
            } => match method {
                "GET" | "HEAD" => self.serve_manifest(
                    &state,
                    req,
                    repository_name,
                    reference,
                    &principal_arn,
                    now,
                ),
                "PUT" => self.put_manifest(&state, req, repository_name, reference, now),
                _ => registry_unsupported(MANIFEST_METHODS),
            },
            RegistryV2Target::Blob {
                repository_name,
                digest,
            } if is_read(method) => serve_blob(&state, req, repository_name, digest),
            RegistryV2Target::Blob { .. } => registry_unsupported(REGISTRY_READ_METHODS),
            RegistryV2Target::BlobUploads { repository_name } if method == "POST" => {
                start_blob_upload(&state, req, repository_name, now)
            }
            RegistryV2Target::BlobUploads { .. } => registry_unsupported(UPLOADS_METHODS),
            RegistryV2Target::BlobUpload {
                repository_name,
                upload_id,
            } => match method {
                "GET" => upload_status(&state, repository_name, upload_id),
                "PATCH" => append_to_upload(&state, req, repository_name, upload_id),
                "PUT" => finish_upload(&state, req, repository_name, upload_id),
                "DELETE" => cancel_upload(&state, repository_name, upload_id),
                _ => registry_unsupported(UPLOAD_SESSION_METHODS),
            },
            RegistryV2Target::Unserved => registry_unsupported(REGISTRY_READ_METHODS),
        }
    }

    /// Store the manifest a `PUT /v2/<name>/manifests/<reference>` carries as an image of
    /// the repository, under the tag the reference names (or, for a digest reference,
    /// untagged).
    ///
    /// The write is the store's own
    /// ([`store_pushed_image`](crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State::store_pushed_image)),
    /// the very one `PutImage` makes, so the repository's tag mutability, its caps and the
    /// registry's byte budget hold the same way and the image is what `DescribeImages`,
    /// `ListImages` and `BatchGetImage` report. Two things are this endpoint's own:
    ///
    /// - a manifest list or image index references other MANIFESTS rather than blobs, and
    ///   the OCI Distribution Spec refuses one naming a manifest the repository does not
    ///   hold with `MANIFEST_BLOB_UNKNOWN`, the code it gives a missing blob;
    /// - a client re-pushing content the repository already holds under the same reference
    ///   is answered as a push that succeeded, because a registry PUT is idempotent — a
    ///   `docker push` of an unchanged image re-sends every manifest.
    ///
    /// What this plane cannot do that `PutImage` does is publish the push's EventBridge
    /// event: that needs the in-process callback an operation context carries, and a
    /// request served before routing has none.
    fn put_manifest(
        &self,
        state: &::engine::ServiceState<
            crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
        >,
        req: &RtRequest,
        repository_name: &str,
        reference: &str,
        now: ::std::time::SystemTime,
    ) -> RtResponse {
        let Some(manifest) = request_body(req)
            .and_then(|bytes| ::std::str::from_utf8(bytes).ok())
            .filter(|text| ::serde_json::from_str::<::serde_json::Value>(text).is_ok())
        else {
            return registry_error(400, "MANIFEST_INVALID", MANIFEST_INVALID_MESSAGE);
        };
        let digest = crate::state::manifest_digest(manifest);
        let tag = if crate::state::is_layer_digest(reference) {
            // A digest reference has to address the very bytes sent.
            if reference != digest {
                return registry_error(400, "DIGEST_INVALID", DIGEST_INVALID_MESSAGE);
            }
            None
        } else if is_tag(reference) {
            Some(reference)
        } else {
            return registry_error(400, "TAG_INVALID", TAG_INVALID_MESSAGE);
        };
        let media_type = req
            .headers()
            .get("content-type")
            .map(|value| value.split(';').next().unwrap_or(value).trim())
            .filter(|value| !value.is_empty() && honoured_media_type(value) == *value);

        // Planned with no lock of this store held: the resolution reads AWS Signer's store,
        // exactly as `PutImage` plans them.
        let planned_signings =
            crate::state::signing::planned_signings(&*self.engine, repository_name, now);

        let mut store = state.lock();
        if let Err(refused) = repository_for_push(&mut store, req, repository_name, now) {
            return refused;
        }
        let Ok(repo) = store.repository(repository_name) else {
            return registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE);
        };
        if let crate::state::ManifestContent::List(children) =
            crate::state::manifest_content(manifest)
        {
            if children.iter().any(|child| !repo.images.contains_key(child)) {
                return registry_error(400, "MANIFEST_BLOB_UNKNOWN", MANIFEST_BLOB_UNKNOWN_MESSAGE);
            }
        }
        let push = crate::state::ImagePush {
            repository_name,
            manifest,
            media_type,
            tag,
            digest: &digest,
        };
        match store.store_pushed_image(push, now, planned_signings) {
            Ok(_) | Err(crate::state::ImagePushRefusal::ImageAlreadyExists { .. }) => {
                created_response(&format!("/v2/{repository_name}/manifests/{digest}"), &digest)
            }
            Err(crate::state::ImagePushRefusal::RepositoryNotFound(_)) => {
                registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE)
            }
            Err(crate::state::ImagePushRefusal::LayersNotFound { .. }) => {
                registry_error(400, "MANIFEST_BLOB_UNKNOWN", MANIFEST_BLOB_UNKNOWN_MESSAGE)
            }
            // ECR's registry endpoint answers an overwrite of an immutable tag as an invalid
            // tag; the message is the one `PutImage` refuses the same push with.
            Err(crate::state::ImagePushRefusal::TagImmutable { .. }) => {
                registry_error(400, "TAG_INVALID", TAG_IMMUTABLE_MESSAGE)
            }
            Err(
                crate::state::ImagePushRefusal::ByteBudgetExhausted
                | crate::state::ImagePushRefusal::ImageCeilingReached { .. }
                | crate::state::ImagePushRefusal::TagCeilingReached { .. },
            ) => registry_error(400, "DENIED", CAPACITY_MESSAGE),
            Err(crate::state::ImagePushRefusal::NotStored { .. }) => {
                registry_error(500, "UNKNOWN", "the manifest was not stored")
            }
        }
    }
}

/// Make sure the repository a push names exists: it does already, or a repository creation
/// template applied for `CREATE_ON_PUSH` matches the name and the repository is created
/// from it ("When you push an image to a repository that does not yet exist", ECR creates
/// it on your behalf). With no matching template the push is refused as one naming an
/// unknown repository, because ECR "will not create a repository with default settings".
///
/// The ARN names the Region the registry host the client reached states
/// (`<account>.dkr.ecr.<region>.amazonaws.com`), or the default Region for a host that
/// states none — a registry reached at `localhost`, say.
fn repository_for_push(
    store: &mut crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
    req: &RtRequest,
    repository_name: &str,
    now: ::std::time::SystemTime,
) -> Result<(), RtResponse> {
    if store.repository(repository_name).is_ok() {
        return Ok(());
    }
    let authority = request_authority(req);
    let host = authority.rsplit_once(':').map_or(authority, |(host, _port)| host);
    let region = crate::state::ecr_registry_host_parts(host)
        .map_or(crate::state::DEFAULT_REGION, |(_account, region)| region)
        .to_string();
    store
        .create_repository_on_push(repository_name, &region, now)
        .map_err(|refusal| match refusal {
            crate::state::CreateOnPushRefusal::NoMatchingTemplate => {
                registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE)
            }
            crate::state::CreateOnPushRefusal::RepositoryCeilingReached => {
                registry_error(400, "DENIED", CAPACITY_MESSAGE)
            }
        })
}

/// Whether `method` is one of the two read methods.
fn is_read(method: &str) -> bool {
    matches!(method, "GET" | "HEAD")
}

/// Whether `reference` is a tag as the OCI Distribution Spec spells one:
/// `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`.
fn is_tag(reference: &str) -> bool {
    const MAX_TAG_LENGTH: usize = 128;
    let mut characters = reference.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    reference.len() <= MAX_TAG_LENGTH
        && (first.is_ascii_alphanumeric() || first == '_')
        && characters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// The bytes a request carries, or `None` when its body is not held in memory (the router
/// buffers every request it dispatches, so that is not reached in practice).
fn request_body(req: &RtRequest) -> Option<&[u8]> {
    req.body().bytes()
}

/// The decoded value of query parameter `name`, or `None` when the query does not carry it.
fn query_parameter(req: &RtRequest, name: &str) -> Option<String> {
    let query = req.uri().split_once('?').map(|(_, query)| query)?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (::smithy_server_runtime::percent_decode(key) == name)
            .then(|| ::smithy_server_runtime::percent_decode(value))
    })
}

/// The address of one upload session, which every answer about it names in `Location`.
fn upload_location(repository_name: &str, upload_id: &str) -> String {
    format!("/v2/{repository_name}/blobs/uploads/{upload_id}")
}

/// The `Range` an upload session reports: `0-<last byte received>`, which the registry API
/// spells `0-0` for a session that has received nothing.
fn received_range(received: usize) -> String {
    format!("0-{}", received.saturating_sub(1))
}

/// Open a blob upload (`POST /v2/<name>/blobs/uploads/`), or — with `?digest=` — upload
/// the whole blob in this one request.
///
/// A cross-repository mount (`?mount=&from=`) is answered as ECR answers it while blob
/// mounting is not enabled for the registry: with a new upload session, so the client
/// uploads the blob instead. The session is the store's own record of an in-flight upload
/// ([`open_layer_upload`](crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State::open_layer_upload)),
/// the same one `InitiateLayerUpload` opens.
fn start_blob_upload(
    state: &::engine::ServiceState<
        crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
    >,
    req: &RtRequest,
    repository_name: &str,
    now: ::std::time::SystemTime,
) -> RtResponse {
    let mut store = state.lock();
    if let Err(refused) = repository_for_push(&mut store, req, repository_name, now) {
        return refused;
    }
    if let Some(claimed) = query_parameter(req, "digest") {
        let content = request_body(req).unwrap_or_default();
        return register_monolithic_blob(&mut store, repository_name, &claimed, content);
    }
    let Ok(upload_id) = store.open_layer_upload(repository_name, now) else {
        return registry_error(429, "TOOMANYREQUESTS", UPLOAD_CAPACITY_MESSAGE);
    };
    session_response(202, repository_name, &upload_id, 0)
}

/// Append the chunk a `PATCH` carries to an open upload session.
///
/// A `Content-Range` the client states has to begin where the session's received bytes
/// end; one that does not is refused with `416` and the range the session does hold, so a
/// client resumes from there. The chunk counts against the same per-upload cap and
/// registry-wide byte budget an `UploadLayerPart` does.
fn append_to_upload(
    state: &::engine::ServiceState<
        crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
    >,
    req: &RtRequest,
    repository_name: &str,
    upload_id: &str,
) -> RtResponse {
    let chunk = request_body(req).unwrap_or_default();
    let mut store = state.lock();
    if store.repository(repository_name).is_err() {
        return registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE);
    }
    let has_budget = store.has_byte_budget_for(chunk.len());
    let Some(upload) = store.upload_mut(repository_name, upload_id) else {
        return registry_error(404, "BLOB_UPLOAD_UNKNOWN", BLOB_UPLOAD_UNKNOWN_MESSAGE);
    };
    if let Err(response) = append_chunk(upload, req, chunk, has_budget) {
        // fork: a session whose failed write could not be undone is closed, so the client
        // starts the upload again (#68).
        if upload.received.is_broken() {
            store.uploads.remove(upload_id);
        }
        return response;
    }
    let received = upload.received_len();
    session_response(202, repository_name, upload_id, received)
}

/// Append `chunk` to `upload`, honouring a `Content-Range` the request states, or the
/// refusal the registry answers when it cannot be appended. An empty chunk appends nothing.
fn append_chunk(
    upload: &mut crate::state::LayerUpload,
    req: &RtRequest,
    chunk: &[u8],
    has_budget: bool,
) -> Result<(), RtResponse> {
    let first_byte = upload.next_part_first_byte();
    if let Some(range) = req.headers().get("content-range") {
        let stated_start = range
            .trim()
            .trim_start_matches("bytes ")
            .split('-')
            .next()
            .and_then(|start| start.trim().parse::<i64>().ok());
        if stated_start != Some(first_byte) {
            let mut refused =
                registry_error(416, "BLOB_UPLOAD_INVALID", RANGE_NOT_SATISFIABLE_MESSAGE);
            refused
                .headers_mut()
                .insert("range", received_range(upload.received_len()));
            return Err(refused);
        }
    }
    if chunk.is_empty() {
        return Ok(());
    }
    if !has_budget {
        return Err(registry_error(413, "BLOB_UPLOAD_INVALID", CAPACITY_MESSAGE));
    }
    let last_byte = first_byte.saturating_add(i64::try_from(chunk.len()).unwrap_or(i64::MAX) - 1);
    upload.receive_part(first_byte, last_byte, chunk).map(|_| ()).map_err(|rejection| match rejection {
        // fork: the registry could not write the chunk to the upload's file (#68): its own
        // fault, and the session stays as the last chunk left it.
        crate::state::LayerPartRejection::StorageFailed => {
            registry_error(500, "UNKNOWN", STORAGE_FAILED_MESSAGE)
        }
        _ => registry_error(413, "BLOB_UPLOAD_INVALID", CAPACITY_MESSAGE),
    })
}

/// fork: what a registry request is answered when the registry could not write or read the
/// file a blob's bytes are kept in (#68).
const STORAGE_FAILED_MESSAGE: &str = "the registry could not store the blob; retry the upload";

/// Finish an upload session (`PUT …/uploads/<uuid>?digest=`): append the final chunk the
/// request carries, if any, verify the assembled bytes hash to the digest the client
/// asserts, and register the blob on the repository.
///
/// A digest that does not match leaves the session exactly as it was before this request,
/// so the client can retry; a match closes the session.
fn finish_upload(
    state: &::engine::ServiceState<
        crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
    >,
    req: &RtRequest,
    repository_name: &str,
    upload_id: &str,
) -> RtResponse {
    let chunk = request_body(req).unwrap_or_default();
    let mut store = state.lock();
    if store.repository(repository_name).is_err() {
        return registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE);
    }
    let has_budget = store.has_byte_budget_for(chunk.len());
    let Some(upload) = store.upload_mut(repository_name, upload_id) else {
        return registry_error(404, "BLOB_UPLOAD_UNKNOWN", BLOB_UPLOAD_UNKNOWN_MESSAGE);
    };
    let Some(claimed) = query_parameter(req, "digest") else {
        return registry_error(400, "DIGEST_INVALID", DIGEST_INVALID_MESSAGE);
    };
    let held_before = upload.received_len();
    if let Err(response) = append_chunk(upload, req, chunk, has_budget) {
        // fork: a session whose failed write could not be undone is closed, so the client
        // starts the upload again (#68).
        if upload.received.is_broken() {
            store.uploads.remove(upload_id);
        }
        return response;
    }
    // fork: the digest is read from the upload's file (#68).
    let digest = match upload.received.digest() {
        Ok(digest) => digest,
        Err(error) => {
            ::tracing::error!(%error, "an ECR upload file could not be read for its digest");
            // The session goes back to what it held before this request, so the client can
            // send the same final chunk again.
            // A session that cannot be put back is closed: the client starts the upload
            // again rather than resuming one that reports bytes it never kept.
            if let Err(error) = upload.received.truncate(held_before) {
                ::tracing::error!(%error, "an ECR upload file could not be cut back to its last chunk");
                store.uploads.remove(upload_id);
            }
            return registry_error(500, "UNKNOWN", STORAGE_FAILED_MESSAGE);
        }
    };
    if digest != claimed {
        if let Err(error) = upload.received.truncate(held_before) {
            ::tracing::error!(%error, "an ECR upload file could not be cut back to its last chunk");
            store.uploads.remove(upload_id);
            return registry_error(500, "UNKNOWN", STORAGE_FAILED_MESSAGE);
        }
        return registry_error(400, "DIGEST_INVALID", DIGEST_INVALID_MESSAGE);
    }
    // The digest matched, so the upload's file becomes the blob's: synced, then renamed,
    // so no file that names itself a blob holds anything else.
    let assembled = ::std::mem::take(&mut upload.received);
    let blob = match assembled.into_blob() {
        Ok(blob) => blob,
        Err(error) => {
            ::tracing::error!(%error, "an ECR upload file could not be closed into a blob");
            store.uploads.remove(upload_id);
            return registry_error(500, "UNKNOWN", STORAGE_FAILED_MESSAGE);
        }
    };
    let answered = register_stored_blob(&mut store, repository_name, &claimed, blob);
    if answered.status().as_u16() == 201 {
        store.uploads.remove(upload_id);
    }
    answered
}

/// Register `content` on `repository_name` under `claimed`, once it is verified to be the
/// digest of exactly those bytes: `201` addressing the blob, or the refusal.
///
/// The registration is the store's own
/// ([`register_layer_blob`](crate::state::Repo::register_layer_blob)), the very one
/// `CompleteLayerUpload` makes. A blob the repository already holds is a success here, as a
/// registry PUT is: the client's bytes are the ones the repository holds.
fn register_monolithic_blob(
    store: &mut crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
    repository_name: &str,
    claimed: &str,
    content: &[u8],
) -> RtResponse {
    if crate::state::content_digest(content) != claimed {
        return registry_error(400, "DIGEST_INVALID", DIGEST_INVALID_MESSAGE);
    }
    if !store.has_byte_budget_for(content.len()) {
        return registry_error(413, "BLOB_UPLOAD_INVALID", CAPACITY_MESSAGE);
    }
    // fork: the bytes go to a file of the blob store (#68), written only once the digest
    // and the budget hold.
    let blob = match crate::state::blob_store::store_bytes(content) {
        Ok(blob) => blob,
        Err(error) => {
            ::tracing::error!(%error, "a pushed ECR blob could not be written to its file");
            return registry_error(500, "UNKNOWN", STORAGE_FAILED_MESSAGE);
        }
    };
    register_stored_blob(store, repository_name, claimed, blob)
}

/// Register `content`, already in a file of the blob store and verified to hash to
/// `claimed`, on `repository_name`: `201` addressing the blob, or the refusal.
fn register_stored_blob(
    store: &mut crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
    repository_name: &str,
    claimed: &str,
    content: crate::state::blob_store::StoredBlob,
) -> RtResponse {
    if !store.has_byte_budget_for(content.len()) {
        return registry_error(413, "BLOB_UPLOAD_INVALID", CAPACITY_MESSAGE);
    }
    let Ok(repo) = store.repository_mut(repository_name) else {
        return registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE);
    };
    if repo.register_layer_blob(claimed, content).is_err() {
        return registry_error(400, "DENIED", CAPACITY_MESSAGE);
    }
    created_response(&format!("/v2/{repository_name}/blobs/{claimed}"), claimed)
}

/// The progress of an upload session: `204` with the range received so far.
fn upload_status(
    state: &::engine::ServiceState<
        crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
    >,
    repository_name: &str,
    upload_id: &str,
) -> RtResponse {
    let mut store = state.lock();
    if store.repository(repository_name).is_err() {
        return registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE);
    }
    let Some(upload) = store.upload_mut(repository_name, upload_id) else {
        return registry_error(404, "BLOB_UPLOAD_UNKNOWN", BLOB_UPLOAD_UNKNOWN_MESSAGE);
    };
    let received = upload.received_len();
    session_response(204, repository_name, upload_id, received)
}

/// Cancel an upload session: its bytes are dropped and its id resolves to nothing.
fn cancel_upload(
    state: &::engine::ServiceState<
        crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
    >,
    repository_name: &str,
    upload_id: &str,
) -> RtResponse {
    let mut store = state.lock();
    if store.repository(repository_name).is_err() {
        return registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE);
    }
    if store.upload_mut(repository_name, upload_id).is_none() {
        return registry_error(404, "BLOB_UPLOAD_UNKNOWN", BLOB_UPLOAD_UNKNOWN_MESSAGE);
    }
    store.uploads.remove(upload_id);
    empty_response(204)
}

/// An answer about an upload session: its `Location`, its id, and the range received.
fn session_response(
    status_code: u16,
    repository_name: &str,
    upload_id: &str,
    received: usize,
) -> RtResponse {
    let mut response = empty_response(status_code);
    let headers = response.headers_mut();
    headers.insert("location", upload_location(repository_name, upload_id));
    headers.insert("docker-upload-uuid", upload_id.to_string());
    headers.insert("range", received_range(received));
    response
}

/// `201 Created` for content now stored at `location` under `digest`.
fn created_response(location: &str, digest: &str) -> RtResponse {
    let mut response = empty_response(201);
    let headers = response.headers_mut();
    headers.insert("location", location.to_string());
    headers.insert(CONTENT_DIGEST_HEADER, digest.to_string());
    response
}

/// An answer with no body, carrying the registry API version header.
fn empty_response(status_code: u16) -> RtResponse {
    let mut response = RtResponse::new(status(status_code), SdkBody::empty());
    registry_headers(&mut response);
    response.headers_mut().insert("content-length", "0");
    response
}

impl<Eng: Send + Sync + 'static> EmulatedService<Eng> {
    /// Serve the manifest `reference` addresses in `repository_name` — and, for a `GET`,
    /// record the pull it is.
    ///
    /// The reference is a digest when it is written as content is addressed
    /// (`<algorithm>:<hex>`) and a tag otherwise, which is how a registry reads the one
    /// path segment that carries either. The document served is the stored manifest, in a
    /// schema the request's `Accept` list admits — the same negotiation `BatchGetImage`
    /// makes for the same stored image (`crate::state::negotiated_manifest`), so the API
    /// and the registry endpoint cannot answer two different documents for one pull.
    fn serve_manifest(
        &self,
        state: &::engine::ServiceState<
            crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
        >,
        req: &RtRequest,
        repository_name: &str,
        reference: &str,
        principal_arn: &str,
        now: ::std::time::SystemTime,
    ) -> RtResponse {
        let identifier = addressed_image(reference);
        let accepted = accepted_media_types(req);
        let served = {
            let store = state.lock();
            let Ok(repo) = store.repository(repository_name) else {
                return registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE);
            };
            let Ok(image) = repo.lookup_image(&identifier) else {
                return registry_error(404, "MANIFEST_UNKNOWN", MANIFEST_UNKNOWN_MESSAGE);
            };
            let (document, media_type) =
                crate::state::negotiated_manifest(image, accepted.as_deref());
            // The digest of the document SERVED, which is what the content digest header
            // states: for the stored document that is the image's own digest, and for the
            // same image re-spelled in another schema it is that document's digest. The
            // image's identity in the repository is `image.digest` either way, which is
            // what the pull below is recorded against.
            let served_digest = if document == image.manifest {
                image.digest.clone()
            } else {
                crate::state::manifest_digest(&document)
            };
            (document, media_type, image.digest.clone(), served_digest)
        };
        let (document, media_type, image_digest, served_digest) = served;

        // A `GET` of a manifest IS the pull: it is what hands a client the document the
        // rest of the image is fetched from, so it is what ECR records a pull time and a
        // pull count for. A `HEAD` reports on the manifest without transferring it.
        if req.method() == "GET" {
            state
                .lock()
                .record_image_pull(repository_name, &image_digest, principal_arn, now);
            // Published with no store lock held, into the CloudWatch store rather than
            // this one.
            crate::state::pull_metrics::count_repository_pull(&*self.engine, repository_name);
        }

        let content_type = media_type
            .as_deref()
            .map_or(REGISTRY_JSON_CONTENT_TYPE, honoured_media_type);
        content_response(
            &::bytes::Bytes::from(document),
            content_type,
            &served_digest,
            req.method() == "GET",
        )
    }
}

/// Serve the blob `digest` addresses in `repository_name`.
///
/// A blob is in a repository because a layer upload against it was COMPLETED, which is the
/// record this reads (`crate::state::Repo::layer_blobs`) and the same record the layer
/// download plane serves the bytes from. A pure READ: following the same address twice
/// answers the same bytes and changes nothing a later caller sees.
fn serve_blob(
    state: &::engine::ServiceState<
        crate::state::ComAmazonawsEcrAmazonec2containerregistryV20150921State,
    >,
    req: &RtRequest,
    repository_name: &str,
    digest: &str,
) -> RtResponse {
    let store = state.lock();
    let Ok(repo) = store.repository(repository_name) else {
        return registry_error(404, "NAME_UNKNOWN", NAME_UNKNOWN_MESSAGE);
    };
    // A digest this repository holds no blob under addresses no content here, whether it
    // is a digest of another repository's layer or not a content digest at all.
    let Some(blob) = repo.layer_blobs.get(digest) else {
        return registry_error(404, "BLOB_UNKNOWN", BLOB_UNKNOWN_MESSAGE);
    };
    let content = blob.content.clone();
    let blob_digest = blob.digest.clone();
    drop(store);
    // fork: a blob's bytes are in a file of the blob store (#68), streamed to a listener's
    // client as it reads them.
    let length = content.as_ref().map_or(0, crate::state::blob_store::StoredBlob::len);
    let body = match &content {
        Some(stored) if req.method() == "GET" => match crate::service::stored_blob_body(req, stored) {
            Ok(body) => body,
            Err(error) => {
                ::tracing::error!(%error, "an ECR blob file could not be read for a pull");
                return registry_error(500, "UNKNOWN", STORAGE_FAILED_MESSAGE);
            }
        },
        _ => SdkBody::empty(),
    };
    let mut response = RtResponse::new(status(200), body);
    registry_headers(&mut response);
    response.headers_mut().insert("content-type", BLOB_CONTENT_TYPE.to_string());
    response.headers_mut().insert("content-length", length.to_string());
    response
        .headers_mut()
        .insert(CONTENT_DIGEST_HEADER, blob_digest);
    response
}

/// `media_type` when it is one this plane may state in a `Content-Type`, and the generic
/// registry JSON type when it is not.
///
/// The value reaches here from a PUSHED manifest — `PutImage` records the media type the
/// caller named, else the one the caller's own document states — so it is checked before it
/// travels into a response header: a media type is a short run of visible ASCII
/// ([`MAX_MEDIA_TYPE_LENGTH`]), and a value carrying anything else is not one, never mind
/// one a header may carry. Checked here rather than at the push, because what the registry
/// RECORDS is what the caller stated and what an API read reports is that record; it is
/// only this plane that states it as a header.
fn honoured_media_type(media_type: &str) -> &str {
    let is_media_type = !media_type.is_empty()
        && media_type.len() <= MAX_MEDIA_TYPE_LENGTH
        && media_type
            .chars()
            .all(|character| character.is_ascii_graphic());
    if is_media_type {
        media_type
    } else {
        REGISTRY_JSON_CONTENT_TYPE
    }
}

/// The image one manifest path segment addresses: a digest when the segment is written the
/// way content is addressed, and a tag otherwise.
fn addressed_image(reference: &str) -> crate::ops::types::ImageIdentifier {
    if crate::state::is_layer_digest(reference) {
        return crate::ops::types::ImageIdentifier {
            image_digest: Some(reference.to_string()),
            image_tag: None,
        };
    }
    crate::ops::types::ImageIdentifier {
        image_digest: None,
        image_tag: Some(reference.to_string()),
    }
}

/// The manifest schemas a request's `Accept` headers admit, as the negotiation this
/// service already makes for a stored image takes them
/// (`crate::state::negotiated_manifest`), or `None` for a request that admits whatever the
/// registry holds.
///
/// A client may send the list as one header or as several, and each entry may carry media
/// type parameters (`;q=0.9`) which name no schema. A wildcard admits every schema, so a
/// list carrying one is the same as naming none.
fn accepted_media_types(req: &RtRequest) -> Option<Vec<String>> {
    let mut accepted: Vec<String> = Vec::new();
    for header in req.headers().get_all("accept") {
        for entry in header.split(',') {
            let media_type = entry.split(';').next().unwrap_or(entry).trim();
            if media_type.is_empty() {
                continue;
            }
            if media_type == "*/*" {
                return None;
            }
            if accepted.len() >= MAX_ACCEPTED_MEDIA_TYPES {
                break;
            }
            accepted.push(media_type.to_string());
        }
    }
    (!accepted.is_empty()).then_some(accepted)
}

/// The `docker login` password a request presents, or `None` when it presents no Basic
/// credential this plane can read one out of.
///
/// The header is `Basic <base64 of user:password>`, which is the authorization token ECR
/// issues read back: the token IS that base64 (`AuthorizationData$authorizationToken`), so
/// a client that sends the token verbatim and one that decodes it for `docker login` send
/// the same header. What authenticates is the PASSWORD — the secret this registry minted —
/// so the user name is read past, the same reading (and the same reasoning) as
/// `services/service-com-amazonaws-codeartifact-codeartifactcontrolplaneservice/src/service/repository_data_plane.rs`'s
/// own `basic_password`; neither service's private helper is reachable from the other, and
/// the shared home for it, if a third needs one, is `services/common`.
///
/// The decode is bounded ([`MAX_CREDENTIAL_HEADER_BYTES`]) and total: a header that is not
/// base64, or whose bytes are not text, carries no credential rather than failing the
/// request some other way.
fn presented_password(req: &RtRequest) -> Option<String> {
    let presented = req.headers().get(::http::header::AUTHORIZATION.as_str())?;
    if presented.len() > MAX_CREDENTIAL_HEADER_BYTES {
        return None;
    }
    let (scheme, credential) = presented.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case(BASIC_SCHEME) {
        return None;
    }
    let decoded = ::aws_smithy_types::base64::decode(credential.trim()).ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (_user, password) = pair.split_once(':')?;
    (!password.is_empty()).then(|| password.to_string())
}

/// The version check `/v2/` answers: a 200 whose body is the empty JSON document, which is
/// how a client that has presented a credential learns the endpoint speaks this API.
fn version_check() -> RtResponse {
    let body = "{}";
    let mut response = RtResponse::new(status(200), SdkBody::from(body));
    registry_headers(&mut response);
    response
        .headers_mut()
        .insert("content-type", REGISTRY_JSON_CONTENT_TYPE);
    response
        .headers_mut()
        .insert("content-length", body.len().to_string());
    response
}

/// One served piece of registry content: its bytes under `content_type`, its own content
/// digest, and its length.
///
/// `with_body` is false for a `HEAD`, which reports what a `GET` of the same address would
/// answer — the same headers, including the length of the content — without transferring
/// it.
fn content_response(
    content: &::bytes::Bytes,
    content_type: &str,
    digest: &str,
    with_body: bool,
) -> RtResponse {
    let body = if with_body {
        SdkBody::from(content.clone())
    } else {
        SdkBody::empty()
    };
    let mut response = RtResponse::new(status(200), body);
    registry_headers(&mut response);
    response
        .headers_mut()
        .insert("content-type", content_type.to_string());
    response
        .headers_mut()
        .insert("content-length", content.len().to_string());
    response
        .headers_mut()
        .insert(CONTENT_DIGEST_HEADER, digest.to_string());
    response
}

/// The body of a refusal that found no such repository in this registry.
const NAME_UNKNOWN_MESSAGE: &str = "repository name not known to registry";

/// The body of a refusal that found no manifest for the reference.
const MANIFEST_UNKNOWN_MESSAGE: &str = "manifest unknown";

/// The body of a refusal that found no blob under the digest.
const BLOB_UNKNOWN_MESSAGE: &str = "blob unknown to registry";

/// The body of a refusal that was presented no credential this registry honours.
const UNAUTHORIZED_MESSAGE: &str = "authentication required";

/// The body of a refusal to a registry operation this registry does not serve.
const UNSUPPORTED_MESSAGE: &str = "the operation is unsupported";

/// The body of a refusal that found no upload session under the id.
const BLOB_UPLOAD_UNKNOWN_MESSAGE: &str = "blob upload unknown to registry";

/// The body of a refusal whose digest is not the digest of the content sent.
const DIGEST_INVALID_MESSAGE: &str = "provided digest did not match uploaded content";

/// The body of a refusal of a manifest that is not a JSON document.
const MANIFEST_INVALID_MESSAGE: &str = "manifest invalid";

/// The body of a refusal of a manifest naming a blob or manifest the repository does not
/// hold.
const MANIFEST_BLOB_UNKNOWN_MESSAGE: &str = "blob unknown to registry";

/// The body of a refusal of a reference that is neither a digest nor a valid tag.
const TAG_INVALID_MESSAGE: &str = "manifest tag did not match URI";

/// The body of a refusal to move a tag the repository holds immutable.
const TAG_IMMUTABLE_MESSAGE: &str =
    "The image tag already exists in the repository and cannot be overwritten because the \
     tag is immutable.";

/// The body of a refusal of a chunk that does not begin where the upload's bytes end.
const RANGE_NOT_SATISFIABLE_MESSAGE: &str = "requested range not satisfiable";

/// The body of a refusal that would take this registry past its own storage bounds.
const CAPACITY_MESSAGE: &str = "the push would exceed this registry's storage limits";

/// The body of a refusal to open an upload while the registry holds its maximum of them.
const UPLOAD_CAPACITY_MESSAGE: &str = "this registry holds its maximum of in-flight uploads";

/// The methods the manifest endpoint serves.
const MANIFEST_METHODS: &str = "GET, HEAD, PUT";

/// The method the upload-opening endpoint serves.
const UPLOADS_METHODS: &str = "POST";

/// The methods an upload session serves.
const UPLOAD_SESSION_METHODS: &str = "GET, PATCH, PUT, DELETE";

/// The challenge a request presenting no honoured credential is refused with: a `401`
/// naming the scheme and the realm a client fetches a credential from, which is how
/// `docker login` discovers where to authenticate.
fn unauthorized(req: &RtRequest) -> RtResponse {
    let mut response = registry_error(401, "UNAUTHORIZED", UNAUTHORIZED_MESSAGE);
    // The realm is the registry endpoint this request reached, because this emulator is
    // what serves it: a client that follows the challenge has to reach the registry it was
    // challenged by. The value is a CALLER's, so only an endpoint this registry may
    // announce itself at survives the one filter every announced address goes through
    // (`crate::state::honoured_endpoint_host`).
    let challenge = format!(
        "Basic realm=\"https://{}/\",service=\"{CHALLENGE_SERVICE}\"",
        crate::state::honoured_endpoint_host(request_authority(req))
    );
    response
        .headers_mut()
        .insert(::http::header::WWW_AUTHENTICATE.as_str(), challenge);
    response
}

/// The refusal a registry operation this registry does not serve is answered with. RFC 9110
/// requires a `405` to state which methods the target does support, so the refusal names
/// them — `allowed` — in `Allow` as well.
fn registry_unsupported(allowed: &'static str) -> RtResponse {
    let mut response = registry_error(405, "UNSUPPORTED", UNSUPPORTED_MESSAGE);
    response
        .headers_mut()
        .insert(::http::header::ALLOW.as_str(), allowed);
    response
}

/// One refusal of the registry API, in that API's own envelope.
fn registry_error(status_code: u16, code: &str, message: &str) -> RtResponse {
    let mut response = error_document(status_code, code, message);
    registry_headers(&mut response);
    response
}

/// The `{"errors":[{"code":…,"message":…}]}` document the registry API states a refusal in.
///
/// Every code and message is a constant of this module, never built from the request, and
/// the document is rendered by the JSON serializer this crate already reads manifests with
/// rather than by string concatenation.
fn error_document(status_code: u16, code: &str, message: &str) -> RtResponse {
    let body = ::serde_json::json!({
        "errors": [{ "code": code, "message": message }]
    })
    .to_string();
    let length = body.len().to_string();
    let mut response = RtResponse::new(status(status_code), SdkBody::from(body));
    response
        .headers_mut()
        .insert("content-type", REGISTRY_JSON_CONTENT_TYPE);
    response.headers_mut().insert("content-length", length);
    response
}

/// The headers every answer of this plane carries: the registry API version a client reads
/// to discover the API, stated whether the answer is content or a refusal.
fn registry_headers(response: &mut RtResponse) {
    response
        .headers_mut()
        .insert(API_VERSION_HEADER, API_VERSION);
}

