# Changelog

Changes this fork makes on top of aws/aws-emulator. Upstream keeps no changelog; its history is in git.

The format is based on [Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.6.3] - 2027-01-01

### Fixed

- A CloudFront distribution serves the viewer the headers its origin answered with, whatever the status, as on AWS. The edge built its answer from the origin's status, body, `Content-Type` and `Content-Encoding` alone, so a paused app's 503 reached the viewer without `Retry-After`, and `Cache-Control` and an app's own headers were lost on every answer. The edge now drops only the hop-by-hop headers and `Content-Length`, replaces `X-Cache` and `X-Amz-Cf-Id` with its own, keeps the headers in the cache entry so a cached answer carries them too, and weakens a strong `ETag` on bytes it compressed itself (#112)

## [0.6.2] - 2026-12-29

### Fixed

- A session on an RDS DB instance endpoint or an ElastiCache endpoint stays open while it is silent, as on AWS, where only the engine's own parameters end an idle session and their defaults never do. The core dropped a connection after 300 seconds without traffic, so a PostgreSQL `LISTEN` or a reader that waited between two queries lost its connection with `unexpected EOF` or `broken pipe`. These endpoints now make no idle cut, and TCP keepalive finds a client that went away (#103)

## [0.6.1] - 2026-12-29 [NOT PUBLISHED]

The v0.6.1 tag run failed on a race in a CI test before it published anything (#107). Its fix ships in 0.6.2.

## [0.6.0] - 2026-12-29

### Changed

- `fork/eks-provisioner` hands every pod the emulator's CA through the pod's own annotation `eks-provisioner.aws-emulator.internal/ca-pem` and a downward API volume at `/etc/aws-emulator`, and adds it to what the image trusts: `AWS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS` name the CA, and `SSL_CERT_DIR` lists the CA's directory before `/etc/ssl/certs` and `/etc/pki/tls/certs`. `SSL_CERT_FILE` is no longer set, so a pod trusts its image's roots as on Amazon EKS, and `ca-bundle.pem` is gone (#99)

### Removed

- The `--system-roots` flag of `fork/eks-provisioner`: pods no longer get a copy of the host's public roots (#99)

### Fixed

- A pod starts in a namespace where an admission webhook lets only one controller create objects. The endpoint webhook created a ConfigMap with the CA in the pod's namespace, that webhook refused the create, and every pod there was refused with it. The endpoint webhook now creates nothing, and a pod whose annotations the CA would push past the API server's limit is refused with a message that names the limit (#99)

## [0.5.8] - 2026-12-28

### Fixed

- A node container on a zone Docker host joins its cluster: the provisioner serves a VPC resolver at the VPC's gateway, port 53 over UDP and TCP, which answers the name of every container on the VPC's network, on whichever engine runs it, and asks the host's resolvers everything else. Each zone host's node container is started with it as its DNS server, so the embedded DNS there asks it for the names its own engine does not run. Before, those nodes knew only their host's containers: `kubeadm join` failed on the lookup of the control plane's name with `server misbehaving`, and the node never joined (#95)

## [0.5.7] - 2026-12-28

### Fixed

- EC2 models us-east-1 with the six Availability Zones AWS reports for it, `us-east-1a` to `us-east-1f`, with the zone ids `use1-az1`, `use1-az2`, `use1-az4`, `use1-az6`, `use1-az3` and `use1-az5`, and a default subnet in each. The restricted zone is `us-east-1e`, which offers only the 69 instance types AWS offers there, and a launch of any other type there is refused with `Unsupported` and AWS's sentence. Before, us-east-1 had three zones and its last one, `us-east-1c`, refused every current-generation type, so a node group of `t3.large` over `us-east-1a`, `us-east-1b` and `us-east-1c` launched no node. Other Regions keep three zones with the last one restricted (#90)

## [0.5.6] - 2026-12-27

### Added

- `eks-provisioner --zone-docker-hosts <file>` runs the node containers of the Availability Zones the file names on other machines' Docker engines (`ssh://` or `tcp://`), one machine per zone, with that machine's VPC network made by the provisioner at the zone's own gateway and address block. The machines join the bridges themselves at layer 2, so the instances keep their EC2 addresses and reach the emulator and the control planes on this host. Every pass removes the remote node containers of clusters that are gone, each pass probes every remote engine once with a 30 second limit, and an engine that does not answer leaves its zone alone for the pass while the other zones go on. A volume attached to one of their instances is refused and keeps its data, since volumes are this host's loop devices (#85)
- `eks-provisioner --vpc-network-mtu <n>` creates every VPC network with that MTU and refuses an existing one with another. It is required with `--zone-docker-hosts`, since the tunnel between the hosts carries less than 1500 bytes (#85)

### Changed

- A node container whose `kubeadm join` never finished (no `/etc/kubernetes/kubelet.conf`) is removed and joined again on the next pass, instead of being kept as a node (#85)
- A node's image credential provider reaches the provisioner at the gateway of the control plane's network rather than the node's own, which is the same address for a node on this host and the right one for a node of a remote zone (#85)

## [0.5.5] - 2026-12-23

### Changed

- `EMULATOR_IAM_ENFORCE=on`: an ECR call on a named repository is decided with the `Condition` of every statement. The gate passes the evaluator the request tags (`aws:RequestTag/<key>`, `aws:TagKeys`), the repository's own tags (`aws:ResourceTag/<key>`) and the principal's tags (`aws:PrincipalTag/<key>`: an IAM user's tags, or a role's tags with the session's tags laid over them). The repository's tags are also published under ECR's own spelling, `ecr:ResourceTag/<key>`. A `Deny` with a `Condition` now refuses when its condition holds. A clause over any other key, or under an operator the evaluator does not implement, grants nothing and still refuses. A `CreateRepository` carrying tags also needs `ecr:TagResource` on the repository, as on AWS. Calls of other services keep the reading they had (#79)
- ECR decides its image and layer operations (`DescribeImages`, `BatchGetImage`, `PutImage` and the layer calls) with the same condition context, built in one place that the IAM gate also reads. It also caps them with the session policies a role session was minted with, so a session scoped down by `Policy` or `PolicyArns` reaches only what that policy allows (#79)

### Security

- The registry plane (`docker push` and `docker pull` over `/v2/`) now authorizes every request as the ECR action it stands for: a blob `HEAD` as `ecr:BatchCheckLayerAvailability`, a blob `GET` as `ecr:GetDownloadUrlForLayer`, a manifest read as `ecr:BatchGetImage`, an upload as `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart` and `ecr:CompleteLayerUpload`, and a manifest `PUT` as `ecr:PutImage`. The decision is made for the principal the token was issued to, with the session tags and session policies that principal carried when `GetAuthorizationToken` issued it, so a holder of the token cannot change them. A refused request gets `403 DENIED`. Before, any unexpired token could read and write every repository (#79)

## [0.5.4] - 2026-12-23

### Added
- `EMULATOR_ECR_BLOB_DIR` names the directory the ECR registry writes layer bytes under. The registry owns the subdirectory `ecr-blobs` there and deletes it when the emulator starts, so blobs live as long as the process, like every other record of the emulator. Without the variable the directory is `aws-emulator-ecr-<pid>` under the system temporary directory, and on Linux the ones that emulators which ended without cleaning up left there are deleted. The emulator refuses to start, naming the directory and the variable, when it cannot write there, and when another running emulator holds the directory's lock file `ecr-blobs.lock` (#68)

### Changed
- ECR keeps the bytes of a layer and of an in-flight upload in files under `EMULATOR_ECR_BLOB_DIR`, not in memory, so the emulator's memory no longer grows with what was pushed, and `EMULATOR_ECR_MAX_STORED_BYTES` is a budget on disk. A blob is written to a temporary file, synced, and renamed into place only after its digest was checked, so a crash never leaves a file that names itself a blob and holds part of one. A pull streams the file to the client. On a staging host the emulator held 9.4 GiB of resident memory after one validation run, and a push was refused with 413 (#68)

## [0.5.3] - 2026-12-22

### Fixed
- ECR: `BatchDeleteImage` frees the layer blobs of a deleted image that no image left in the repository references, and their bytes stop counting against `EMULATOR_ECR_MAX_STORED_BYTES`. A delete used to free only the manifest, so a registry that pushed and deleted images all day refused every blob upload with 413 once the budget was spent (#68)
- The Application Load Balancer logs a connection to a target that did not open within its 10 s connect timeout as a connect timeout, not as "the target sent nothing for the load balancer's idle timeout". Both still answer 504, as on AWS (#69)

## [0.5.2] - 2026-12-19

### Changed
- A release publishes the exact files its acceptance run tested. A version tag no longer reuses an earlier run: the `emulator` job builds the stamped binary once, `kubernetes`, `eks-provisioner` and `fixtures` run that file and record its sha256, and the `release` job compiles nothing, takes both binaries from the same run and refuses to publish when a file's sha256 differs from what was built or what any job ran. A release therefore waits for a full acceptance run, which takes about an hour (#64)
- Every build uses Rust 1.100.1, pinned in `rust-toolchain.toml`, in place of whatever `stable` was on the day of the run (#64)

### Fixed
- `--version` of a released emulator prints its release: the version from the tag, the date of its section in this changelog and the tagged commit. A release published the binary the acceptance run built before the tag existed, so v0.5.1 printed `Version: 0.1.0-dev`, `Release date: unreleased` and `Commit: unknown`. A version tag builds the emulator with those values stamped in, and the release refuses to publish a binary whose `--version` is not the tag's; a pre-release from `fork-preview.yml` is stamped the same way, dated the day it is built (#62)

## [0.5.1] - 2026-12-19

### Fixed
- RDS for PostgreSQL with `EMULATOR_RDS_BACKEND=docker`: `pg_dump` as the master user works, as on RDS. Every database used to inherit a schema `rdsadmin` from `template1`, which the master user cannot read, so `pg_dump` of any database failed with `permission denied for schema rdsadmin`. The extension rules of #52 are now checked by the extensions' install scripts in the container, and no database holds anything of the emulator's own (#58)

## [0.5.0] - 2026-12-17

### Added
- EC2 `CreateVolume` accepts a `SnapshotId`: the volume takes the snapshot's size unless the request asks for a larger one, and the encryption state and KMS key of an encrypted snapshot. It used to answer `InvalidSnapshot.NotFound` for every snapshot. A snapshot that has not completed is refused with `IncorrectState`. The volume's data is not copied
- The CloudFront KeyValueStore data plane (`cloudfront-keyvaluestore`) is mounted: `DescribeKeyValueStore`, `GetKey`, `PutKey` with its `If-Match` check, `DeleteKey`, `UpdateKeys` and `ListKeys` serve the stores CloudFront `CreateKeyValueStore` creates, so an SDK or the AWS CLI can read and write keys a CloudFront Function reads
- With `--auth on`, a request signed with SigV4A (`AWS4-ECDSA-P256-SHA256`), as SDKs sign the KeyValueStore data plane, is accepted when its signature verifies against the emulator's keys or a credential it created, and refused as a bad SigV4 signature is otherwise. Presigned SigV4A URLs are still refused
- A distribution's edge runs the `viewer-request` CloudFront Function its cache behavior associates, from the function's `LIVE` stage, over the event object CloudFront builds for the request. A response the function returns is served without asking the origin, a request it returns goes on with its uri, query string, headers and cookies, and a function that throws or runs out of its budget is answered 503
- A `cloudfront-js-2.0` function can `import cf from 'cloudfront'`: `cf.kvs()` reads the associated key value store (`get` in the string, json and bytes formats, `exists` and `meta`), and `cf.updateRequestOrigin` sends the origin request to another `domainName` with another `hostHeader`, `originPath` or `customHeaders`; another origin property makes the request fail with 503 and is logged. `TestFunction` runs the same module
- A distribution's edge answers a request whose `Host` one of its wildcard alternate domain names covers: `*.example.com` covers `a.example.com`, but not `example.com` or `a.b.example.com`. Where another distribution names the host exactly, that one answers, as CloudFront sends a request to the more specific name. A reverse proxy in front of the emulator reaches a distribution by forwarding the viewer's `Host` unchanged
- `EMULATOR_S3_MAX_OBJECTS_PER_BUCKET`, `EMULATOR_S3_MAX_OBJECT_BYTES_PER_BUCKET`, `EMULATOR_S3_MAX_OBJECTS_TOTAL` and `EMULATOR_S3_MAX_OBJECT_BYTES_TOTAL` raise the S3 object store's ceilings (1,000 objects and 64 MiB per bucket, 10,000 objects and 128 MiB across every bucket, which stay the defaults). A deployment that keeps days of logs or GiB of build artefacts can store them; Loki's writes were refused once its bucket reached 1,000 objects. A value that is not a positive integer keeps the default, as `EMULATOR_ECR_MAX_STORED_BYTES` does (#31)
- eks-provisioner: an EBS volume attached to a node group's instance is a block device in that node's container, so the unmodified EBS CSI driver creates, attaches, formats, mounts and detaches volumes. A volume is a sparse file in the state directory behind a loop device of the host, and it keeps its data across detach and attach. The provisioner releases a loop device when its volume is detached, its node is gone, the attach failed or an earlier provisioner was killed. It needs `losetup` and root
- eks-provisioner: an EBS snapshot keeps the data of its volume, and a volume created from it starts with that data, so a claim restored from a `VolumeSnapshot` finds its files. The provisioner copies the volume on its first pass after `CreateSnapshot`, not at the moment of the call, and holds the writes of the mounted file system while it copies

### Changed
- eks-provisioner: pods reach the emulator as `aws.emulator.internal`. The endpoint webhook maps that name and `000000000000.aws.emulator.internal` to the gateway in the pod's `hostAliases` and sets `AWS_ENDPOINT_URL` and `AWS_ENDPOINT_URL_STS` to `https://aws.emulator.internal:<port>`, so an SDK that prefixes the endpoint host with the account id (the CloudFront KeyValueStore data plane, S3 Control) resolves it; `AWS_ENDPOINT_URL_S3` keeps the gateway's address, where SDKs address buckets by path. The emulator's certificate names both forms, and a cluster token presigned for the name is accepted

### Fixed
- RDS for PostgreSQL with `EMULATOR_RDS_BACKEND=docker`: the master user creates the extensions RDS supports for the version, `pg_stat_statements` and `postgres_fdw` included, which it could not since it stopped being a superuser (#47); a role outside `rds_superuser` still creates only the trusted ones. An extension RDS does not support, such as `file_fdw`, is no longer available, `rds.allowed_extensions` limits what every role creates, and `pg_stat_statements` is preloaded as in RDS's default parameter group (#52)
- `EMULATOR_IAM_ENFORCE=on`: S3, KMS, EKS, RDS, ElastiCache, CloudWatch Logs and EC2 calls are judged on the resources they address, with the ARN formats of the Service Authorization Reference pinned on 2026-12-16, as ECR calls already were. A grant scoped to some buckets, keys, clusters, instances or log groups used to allow every one of them. An action that names no resource type now needs an `Allow` on `"Resource": "*"`; a call whose resource the gate cannot name is still judged on its action alone (#48)
- ELB, Auto Scaling, EKS (clusters and node groups), RDS (instances and clusters) and ElastiCache create their service-linked role the first time the account uses them, with the role's real name and path, as on AWS; it used to exist only after an explicit `CreateServiceLinkedRole`. The caller needs `iam:CreateServiceLinkedRole` on the role, and IAM now decides `iam:AWSServiceName` in that call's conditions; without it the create is refused and nothing is created (#49)
- eks-provisioner: clusters on Kubernetes 1.36 and 1.37 come up. They stayed `CREATING` because the provisioner had no kind node image for them, and 1.36 is the EKS API's default version. The provisioner is built with kind v0.33.0 and runs its images for 1.34 to 1.37 (#53)
- `EMULATOR_IAM_ENFORCE=on`: an ECR call is judged on the repository it addresses. A role allowed `ecr:CreateRepository` on `repository/acme-tenants/*` used to create any repository, because the gate read every `Allow` as a grant on every resource; it is now refused a repository outside that prefix, as on AWS. Calls of the other services are still judged on their action alone (#45)
- IAM `GetRole` answers `NoSuchEntity` for a service-linked role nobody created, as AWS does; it used to report a role the service was said to keep provisioned. The role operations that protect a service-linked role and `UpdateRoleDescription` now resolve only roles the account holds, so a published name nobody created is `NoSuchEntity` there too (#46)
- RDS for PostgreSQL with `EMULATOR_RDS_BACKEND=docker`: the master user is no longer the cluster's superuser. It is `NOSUPERUSER CREATEDB CREATEROLE` and a member of `rds_superuser`, as on RDS, so a statement only a superuser may run, such as `ALTER ROLE ... NOSUPERUSER`, fails in the emulator as it does on RDS (#47)
- RDS for PostgreSQL with `EMULATOR_RDS_BACKEND=docker`: an instance whose container takes the name of one still being removed starts once the name is free. Its `docker run` used to fail on the taken name, and every login was refused with `57P01` (#51)
- ECR: `docker pull` and `docker push` of a large layer no longer stall the connections the emulator relays to its ElastiCache and RDS containers. The layer was copied twice, or hashed, on a runtime thread; a Valkey client with a 100 ms timeout failed while a node pulled an image. Every service's answer now leaves without that copy, S3 objects included (#42)
- An Application Load Balancer passes a WebSocket on to its target. A request that asks to upgrade its connection reaches the target still asking for it, the target's `101 Switching Protocols` reaches the client, and the two connections are joined for as long as either stays open. The target used to receive the request without its `Connection` and `Upgrade` headers and refuse it, so a WebSocket through a load balancer never opened. A switched connection is not closed by the idle timeout, and one that reaches the load balancer through a CloudFront distribution is still not switched. (#35)
- A request addressed to `aws.emulator.internal`, the name pods reach the emulator by, no longer routes as a service named `aws`. An unsigned STS `AssumeRoleWithWebIdentity` from a pod answered `UnknownService`, so no IRSA pod could get credentials
- An Application Load Balancer relays its target's answer as it arrives, so a Server-Sent Events stream reaches the client event by event, on the emulator's endpoint and on the load balancer's own address. The idle timeout is now `idle_timeout.timeout_seconds` and counts inactivity: a target that sends nothing for that long is answered 504, and one that goes quiet after its answer started has its connection closed. Before, the whole answer was held, and cut with 504 at 60 seconds even while the target was sending
- A CloudFront distribution relays its origin's answer as it arrives when the cache behavior neither caches nor compresses it (`Managed-CachingDisabled`, for one), so a Server-Sent Events stream from an app behind a distribution reaches the viewer event by event, on the emulator's endpoint and on the distribution's own address. `OriginReadTimeout` bounds the wait for the answer to start and each pause after it, so an origin that goes quiet for that long after its answer started has the viewer's connection closed. Before, the edge held the whole answer, and the viewer got nothing until the stream ended (#30)

## [0.4.2] - 2026-11-24

### Fixed
- An ECR layer upload may grow to ECR's published maximum layer size, 52,000 MiB, clipped to the registry ceiling `EMULATOR_ECR_MAX_STORED_BYTES` sets; it was capped at 128 MiB, which refused a 211 MB Node.js base layer with 413 on `docker push` (#25)

## [0.4.1] - 2026-11-24

### Added
- `EMULATOR_ECR_MAX_STORED_BYTES` raises the 512 MiB ceiling on the bytes the ECR registry holds (in-flight uploads, layer blobs and manifests together), so a deployment that hosts real images can store them; a full Node.js image with its registry cache did not fit (#25)

## [0.4.0] - 2026-11-23

### Added
- The ECR registry endpoint accepts `docker push`: blob upload sessions (`POST`, chunked `PATCH`, `PUT` with digest check, monolithic `POST ?digest=`, status and cancel), and `PUT` of Docker schema 2 and OCI manifests and indexes, which checks that referenced blobs exist and honours tag immutability. A pushed image is listed by `ListImages` and `DescribeImages` and pulls back through the registry endpoint (#19)
- A push to a repository that does not exist creates it from the most specific repository creation template whose `appliedFor` includes `CREATE_ON_PUSH`, with the template's settings, as on ECR; without a matching template the push is refused with `NAME_UNKNOWN` (#19)
- `fork/eks-provisioner`: nodes pull images from the emulator's ECR with no `imagePullSecret`, as Amazon EKS nodes pull from ECR. Each node trusts the emulator's CA for the registry host (the host of `AWS_ENDPOINT_URL`) in containerd's `certs.d`, and its kubelet runs an image credential provider that gets a fresh ECR authorization token from the provisioner, which answers only a kubelet of the cluster. Nodes that joined earlier are configured on the next reconcile (#21)
- `EMULATOR_MAX_BODY_BYTES` raises the 16 MiB cap on request bodies, so a deployment that receives image layers, which `docker push` sends in one request, can accept them (#19)

## [0.3.1] - 2026-11-23

### Fixed
- An Application Load Balancer answers a request a browser sends from another site, and its CORS preflight, from its listener rules, as on AWS. The front door refused them with 403 `AccessDenied`, so a single-page app could not call an API behind a load balancer on another host (#17)

## [0.3.0] - 2026-11-23

### Added
- eks-provisioner: `--pod-identity-webhook-image` (or `POD_IDENTITY_WEBHOOK_IMAGE`) runs a copy of the pod identity webhook image, pinned by digest, on a host whose address ECR Public throttles (#15)
- `EMULATOR_EKS_CONTROL_PLANE=external` leaves an EKS cluster `CREATING` until a provisioner outside the emulator registers its API server with `PUT /_fork/eks/clusters/{name}/control-plane`, which turns it `ACTIVE` with that endpoint; `GET` on the same route answers the cluster's issuer, version and certificate authority, signing key included (#15)
- `fork/eks-provisioner` runs the control plane of each EKS cluster in kind, signed by the cluster's CA and issuing tokens as its OIDC issuer, joins each node group instance as a node at its private address, authenticates `aws eks get-token` tokens against the cluster's access entries, and deletes the kind cluster with the EKS cluster (#15)
- A version tag also publishes the provisioner binary, with its SHA-256, on the tag's GitHub release (#15)
- `fork/eks-provisioner` installs `amazon-eks-pod-identity-webhook` v0.6.19 on each cluster's control-plane node before the cluster turns `ACTIVE`, so a pod whose service account carries `eks.amazonaws.com/role-arn` gets IRSA as on Amazon EKS (#15)
- `fork/eks-provisioner` gives every container of a pod created outside `kube-system` the emulator's endpoint (`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_STS`) and CA (`AWS_CA_BUNDLE` and `SSL_CERT_FILE` with the public roots, `NODE_EXTRA_CA_CERTS`) through a mutating webhook it serves, and leaves alone a pod that sets `AWS_ENDPOINT_URL` (#15)
- `fork/eks-provisioner/e2e.sh` checks that a pod with an IRSA service account and no AWS variable of its own is the role for `aws sts get-caller-identity` (#15)

### Fixed
- eks-provisioner: a pod identity webhook that never becomes available is reported with what its pods wait for (scheduling, image pull, crash), and stopping on shutdown no longer logs `%!w(<nil>)` (#15)
- An EKS token is accepted for 15 minutes from its signing, as Amazon EKS and STS accept it: the emulator's STS and the provisioner refused it once its 60 second presign expiry passed, so a long `helm --wait` failed with `Unauthorized` (#15)
- A `kube-system` pod with an IRSA role, such as the AWS Load Balancer Controller, gets the emulator's endpoint and CA, instead of exchanging its token at the real STS (#15)
- `fork/eks-provisioner` tears down only the kind clusters it keeps a state directory for, and `e2e.sh` deletes only its own kind cluster and Docker network, so neither removes the clusters of another provisioner on the same host; the Docker network it creates for a VPC carries the VPC's CIDR in its name, so a second emulator's VPC with the same id gets a network of its own (#15)
- EC2 `DescribeTags` reports the tags `CreateTags` writes, each with its key, value, resource id and resource type, filtered by `key`, `value`, `resource-id`, `resource-type` and `tag:<key>` and paged by `MaxResults` (5 to 1000) and `NextToken`; it answered 501 for every request, so `aws_ec2_tag` could not apply (#16)

## [0.2.0] - 2026-11-20

### Added
- An Application Load Balancer passes a request its `forward` action sends to an `instance` or `ip` target on to that target over HTTP/1.1 and answers with the target's response, with 502 when the target cannot be reached and 504 when it does not answer in time; it answered 502 for every such request (#4)
- `EMULATOR_RDS_BACKEND=docker` serves an RDS for PostgreSQL DB instance with a real PostgreSQL server of its major version in a container, behind the instance's own endpoint, which keeps the instance status, `rds.force_ssl` and TLS with the emulator's certificate (#5)
- The `data` acceptance fixture logs in to its RDS instance with the managed secret over TLS and installs `pgcrypto` (#5)
- An `HTTPS` target group gets its requests over TLS, and the load balancer does not validate the target's certificate, as on AWS (#6)
- `EMULATOR_IAM_ENFORCE=on` judges every signed call to every service against the caller's identity-based policies at the action level, and `fork/kubernetes/run.sh` runs with it on, each role holding the policy its controller documents (#7)
- `EMULATOR_ELASTICACHE_BACKEND=docker` serves a Valkey or Redis OSS replication group (cluster mode disabled) or cache cluster with a real server of its engine and major version in a container, behind the endpoints the group publishes, with `AuthToken` as the server's password and TLS with the emulator's certificate under `TransitEncryptionEnabled` (#8)
- The `data` acceptance fixture writes a value to its Valkey group over TLS and reads it back (#8)
- `CreateNodegroup` launches the node group's `desiredSize` EC2 instances of the Amazon EKS optimized AMI, spread over its subnets and tagged `eks:cluster-name` and `eks:nodegroup-name`, and `DeleteNodegroup` terminates them (#9)
- `fork/kubernetes/run.sh` creates a managed node group and runs one kind worker per instance, with the instance's providerID, and checks the ALB targets all of them (#9)
- A container-backed RDS for PostgreSQL or ElastiCache endpoint closes a connection the DB instance's or the cache's VPC security groups do not admit before reading from it, when the source address is held by a network interface of the account; a source no network interface holds is let through (#11)
- `fork/kubernetes/run.sh` runs kind on a Docker network that is also the EKS cluster's VPC, gives the node container the node instance's private address, and sends a request through the ALB the AWS Load Balancer Controller creates and checks the echo pod answers it (#4)
- `fork/kubernetes/run.sh` checks that a pod reaches an RDS for PostgreSQL instance whose security group admits the nodes, and that an instance whose group admits nothing closes the pod's connection; each node sends its traffic to the emulator from its instance's address (#13)
- With `KEEP_CLUSTER=1`, `fork/kubernetes/run.sh` writes `environment.sh`, which a consumer sources to keep working on the emulator and the cluster (#13)
- A version tag publishes the emulator binary its workflow run tested, with its SHA-256, on the tag's GitHub release (#13)
- `fork/kubernetes/run.sh` translates a pod's TCP connection to the emulator to its node instance's address, so a database's security groups judge the node's groups (#13)
- `fork/kubernetes/run.sh` pulls the images its probes and the load balancer controller run once on the host, retrying when the registry refuses, and loads them into every node (#13)

### Fixed
- Removing a deleted DB instance's or cache's container no longer removes a newer container of the same name, such as the one for an instance or group created again with the same identifier; the emulator removes a container by its Docker id, and a container dropped while it starts is removed once `docker run` answers (#12)
- A request the ALB forwards reaches its target only when an inbound rule of the target's security groups admits the load balancer on the traffic port, and answers 502 otherwise, as health checks already did for the health-check port (#6)

## [0.1.0] - 2026-11-18

### Added
- `aws-emulator-fork`, a router that builds only the 22 service crates listed in `fork/services.txt` (#1)
- Seven Terraform acceptance fixtures and `fork/acceptance/run.sh` to run them (#1)
- SSM serves the EKS optimized AL2023 AMI parameters (`/aws/service/eks/optimized-ami/...`) for Kubernetes 1.31 to 1.37 (#1)
- S3 Control is part of the router, so the Terraform AWS provider 6.23+ can read and write S3 bucket tags (#1)
- ElastiCache implements `DeleteReplicationGroup`, so a Terraform stack holding a replication group can be destroyed (#1)
- A read-only web console at `/_console/` that lists the resources of 23 services, with a detail page per resource (#2)
- The router mounts CloudFormation, SQS, EventBridge, Shield and the Price List API, which Cluster API's IAM bootstrap, its instance-state events and the AWS Load Balancer Controller call, and which publishes the EC2 price list file OpenCost reads (#2)
- An `operations` acceptance fixture, and `run.sh` runs a fixture's `check.sh` after `apply` (#2)
- The `edge` fixture attaches a CloudFront response headers policy and checks an invalidation completes (#2)
- EC2 publishes an `EC2 Instance State-change Notification` on the default EventBridge bus for every state an instance moves into, without waiting for another EC2 call (#2)
- `PUT /_fork/eks/clusters/{name}/service-account-issuer-keys` registers a Kubernetes cluster's service account key set for an EKS cluster's OIDC issuer; STS `AssumeRoleWithWebIdentity` and EKS Auth `AssumeRoleForPodIdentity` then accept that cluster's tokens (#2)
- The router mounts EKS Auth (#2)
- `EMULATOR_ELB_LISTENER_SOCKETS=off` makes Application Load Balancers publish an `elb.amazonaws.com` DNS name, which a Kubernetes Ingress status accepts, instead of a socket's `host:port` (#2)
- With `RUST_LOG=info,access=debug` the binary logs each request it answers: operation, status, error code and duration (#2)
- `fork/kubernetes/run.sh` runs IRSA, EKS Pod Identity, the AWS Load Balancer Controller, External Secrets and OpenCost in a kind cluster against the emulator (#2)

### Changed
- The fork's layer lives in `fork/`, its router crate is `aws-emulator-fork-router`, its binary is `aws-emulator-fork`, and `run.sh` reads `ACCEPTANCE_WORK` and `ACCEPTANCE_PORT`; the names no longer carry the downstream project's name (#2)

### Fixed
- An unsigned query-protocol call to the emulator's endpoint, such as STS `AssumeRoleWithWebIdentity`, no longer answers `500 AmbiguousService` while one Application Load Balancer has a rule for `/` (#2)
- Elastic Load Balancing v2 `DescribeTags`, `AddTags` and `RemoveTags` accept a listener's default rule instead of answering `RuleNotFound`, so the AWS Load Balancer Controller can reconcile an Ingress (#2)
- STS `GetCallerIdentity` reports credentials from EKS Auth `AssumeRoleForPodIdentity` as the associated role's session, not as the emulator's own user (#2)
- The Price List API's EC2 instance products carry `marketoption` `OnDemand`, without which OpenCost prices no node from the price list (#2)
- EC2 accepts `CreateTags` and `DeleteTags` on network ACLs, the default one included (#1)
- EC2 revokes an all-protocols security group rule whatever port range the request names (#1)
- ACM reports the same DNS validation record for a wildcard name as for its apex (#1)
- Elastic Load Balancing v2 calls reach the ELBv2 model; the router lacked the Classic front door that serves the shared `elasticloadbalancing` signing name (#1)
- An RDS instance or cluster created with a `Port` listens on it, on another loopback address when 127.0.0.1 already serves that port, so `Endpoint.Port` matches the configuration and Terraform plans no change (#1)
- The emulator's TLS certificate covers `000000000000.localhost`, so clients that prefix the host with the account id still verify it (#1)

[Unreleased]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.6.3...HEAD
[0.6.3]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.6.0...v0.6.2
[0.6.0]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.5.8...v0.6.0
[0.5.8]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.5.7...v0.5.8
[0.5.7]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.5.6...v0.5.7
[0.5.6]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.5.5...v0.5.6
[0.5.5]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/paulohenriquevn/aws-emulator/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/paulohenriquevn/aws-emulator/releases/tag/v0.1.0
